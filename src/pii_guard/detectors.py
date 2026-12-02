"""PII detectors.

Each detector finds candidate spans with a regular expression and, where the
data type allows it, confirms them with a checksum. Detectors are plain
objects so a team can add its own (an internal customer id, for example)
without touching the library.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from enum import StrEnum

from pii_guard.validators import cnpj_is_valid, cpf_is_valid, luhn_is_valid


class PIIType(StrEnum):
    CPF = "cpf"
    CNPJ = "cnpj"
    EMAIL = "email"
    PHONE_BR = "phone_br"
    CREDIT_CARD = "credit_card"


@dataclass(frozen=True, slots=True)
class Match:
    """A PII value found in a piece of text."""

    pii_type: PIIType
    start: int
    end: int
    value: str


@dataclass(frozen=True, slots=True)
class Detector:
    pii_type: PIIType
    pattern: re.Pattern[str]
    validate: Callable[[str], bool] | None = None

    def find(self, text: str) -> Iterator[Match]:
        for m in self.pattern.finditer(text):
            value = m.group(0)
            if self.validate is None or self.validate(value):
                yield Match(self.pii_type, m.start(), m.end(), value)


# Lookarounds keep a match from starting or ending inside a longer number.
CPF = Detector(
    PIIType.CPF,
    re.compile(r"(?<![\d.])\d{3}\.?\d{3}\.?\d{3}-?\d{2}(?![\d-])"),
    cpf_is_valid,
)
CNPJ = Detector(
    PIIType.CNPJ,
    re.compile(r"(?<![\d./])\d{2}\.?\d{3}\.?\d{3}/?\d{4}-?\d{2}(?![\d-])"),
    cnpj_is_valid,
)
EMAIL = Detector(
    PIIType.EMAIL,
    re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
)
PHONE_BR = Detector(
    PIIType.PHONE_BR,
    # Optional +55, two-digit area code (11-99), 8 or 9 digits (mobiles start with 9).
    re.compile(r"(?<!\d)(?:\+?55[\s-]?)?\(?[1-9]\d\)?[\s-]?9?\d{4}[\s-]?\d{4}(?!\d)"),
)
CREDIT_CARD = Detector(
    PIIType.CREDIT_CARD,
    re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)"),
    luhn_is_valid,
)

DEFAULT_DETECTORS: tuple[Detector, ...] = (CNPJ, CPF, CREDIT_CARD, EMAIL, PHONE_BR)


def find_all(text: str, detectors: Iterable[Detector] = DEFAULT_DETECTORS) -> list[Match]:
    """Return non-overlapping matches, preferring earlier detectors on overlap.

    Order matters: CNPJ runs before CPF and cards before phones, so a valid
    14-digit CNPJ is not also reported as a phone number.
    """
    taken: list[tuple[int, int]] = []
    found: list[Match] = []
    for detector in detectors:
        for match in detector.find(text):
            if any(match.start < end and start < match.end for start, end in taken):
                continue
            taken.append((match.start, match.end))
            found.append(match)
    return sorted(found, key=lambda m: m.start)
