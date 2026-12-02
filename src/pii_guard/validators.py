"""Checksum validators.

Pattern matching alone produces false positives: any 11-digit number looks
like a CPF. Brazilian taxpayer ids and payment cards carry check digits, so a
candidate is reported only when its check digits are correct.
"""

from __future__ import annotations

import re

_NON_DIGIT = re.compile(r"\D")


def digits_only(value: str) -> str:
    """Return the digits of ``value``, dropping punctuation and spaces."""
    return _NON_DIGIT.sub("", value)


def _repeated(d: str) -> bool:
    return len(set(d)) == 1


def cpf_is_valid(value: str) -> bool:
    """Validate a CPF (Brazilian individual taxpayer id) by its two check digits."""
    d = digits_only(value)
    if len(d) != 11 or _repeated(d):
        return False
    for position in (9, 10):
        total = sum(int(d[i]) * (position + 1 - i) for i in range(position))
        check = (total * 10) % 11 % 10
        if check != int(d[position]):
            return False
    return True


def cnpj_is_valid(value: str) -> bool:
    """Validate a CNPJ (Brazilian company taxpayer id) by its two check digits."""
    d = digits_only(value)
    if len(d) != 14 or _repeated(d):
        return False
    weights_first = [5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2]
    weights_second = [6, *weights_first]
    for weights, position in ((weights_first, 12), (weights_second, 13)):
        total = sum(int(d[i]) * w for i, w in enumerate(weights))
        remainder = total % 11
        check = 0 if remainder < 2 else 11 - remainder
        if check != int(d[position]):
            return False
    return True


def luhn_is_valid(value: str) -> bool:
    """Validate a payment card number with the Luhn checksum."""
    d = digits_only(value)
    if not 13 <= len(d) <= 19:
        return False
    total = 0
    for i, ch in enumerate(reversed(d)):
        n = int(ch)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0
