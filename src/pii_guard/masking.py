"""Masking strategies.

Different consumers need different trade-offs between protection and utility:

| Strategy   | Output example (CPF)     | Joinable | Reversible | Use for |
|------------|--------------------------|----------|------------|---------|
| redact     | ``[CPF]``                | no       | no         | logs, free text |
| partial    | ``***.***.***-25``       | no       | no         | support screens |
| hash       | ``sha256:3b1f...``       | yes      | no         | analytics joins |
| tokenize   | ``tok_cpf_8f2a...``      | yes      | no*        | cross-system joins with a managed key |

*Tokens are keyed HMACs, so they cannot be reversed; re-identification goes
through the system of record, never through the token.
"""

from __future__ import annotations

import hashlib
import hmac
from collections.abc import Callable
from enum import StrEnum

from pii_guard.detectors import Match, PIIType
from pii_guard.validators import digits_only


class Strategy(StrEnum):
    REDACT = "redact"
    PARTIAL = "partial"
    HASH = "hash"
    TOKENIZE = "tokenize"


def _normalize(match: Match) -> str:
    """Canonical form, so ``123.456.789-09`` and ``12345678909`` mask identically."""
    if match.pii_type in {PIIType.CPF, PIIType.CNPJ, PIIType.CREDIT_CARD, PIIType.PHONE_BR}:
        return digits_only(match.value)
    return match.value.strip().lower()


def redact(match: Match) -> str:
    return f"[{match.pii_type.value.upper()}]"


def partial(match: Match, keep: int = 2) -> str:
    """Keep the last ``keep`` characters of the value (4 for cards and phones)."""
    if match.pii_type in {PIIType.CREDIT_CARD, PIIType.PHONE_BR}:
        keep = 4
    if match.pii_type is PIIType.EMAIL:
        local, _, domain = match.value.partition("@")
        return f"{local[:1]}***@{domain}"
    visible = match.value[-keep:]
    hidden = "".join("*" if ch.isalnum() else ch for ch in match.value[:-keep])
    return hidden + visible


def hash_value(match: Match, salt: str = "") -> str:
    digest = hashlib.sha256((salt + _normalize(match)).encode()).hexdigest()
    return f"sha256:{digest[:32]}"


def tokenize(match: Match, key: bytes) -> str:
    """Deterministic keyed token. Same value + same key = same token."""
    if len(key) < 32:
        raise ValueError("tokenization key must be at least 32 bytes")
    mac = hmac.new(key, _normalize(match).encode(), hashlib.sha256).hexdigest()
    return f"tok_{match.pii_type.value}_{mac[:24]}"


def strategy_fn(strategy: Strategy, *, key: bytes | None = None, salt: str = "") -> Callable[[Match], str]:
    if strategy is Strategy.REDACT:
        return redact
    if strategy is Strategy.PARTIAL:
        return partial
    if strategy is Strategy.HASH:
        return lambda m: hash_value(m, salt)
    if strategy is Strategy.TOKENIZE:
        if key is None:
            raise ValueError("tokenize needs a key; load it from your secret manager")
        return lambda m: tokenize(m, key)
    raise ValueError(f"unknown strategy: {strategy}")
