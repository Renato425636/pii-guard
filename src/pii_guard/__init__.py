"""pii-guard: find, mask and tokenize personal data in text and tables."""

from pii_guard.detectors import DEFAULT_DETECTORS, Detector, Match, PIIType, find_all
from pii_guard.masking import Strategy
from pii_guard.scanner import ColumnReport, mask_text, scan_rows

__all__ = [
    "DEFAULT_DETECTORS",
    "ColumnReport",
    "Detector",
    "Match",
    "PIIType",
    "Strategy",
    "find_all",
    "mask_text",
    "scan_rows",
]
__version__ = "0.1.0"
