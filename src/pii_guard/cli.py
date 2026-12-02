"""Command line interface.

pii-guard scan customers.csv
pii-guard mask customers.csv --policy policy.json -o masked.csv
"""

from __future__ import annotations

import argparse
import contextlib
import csv
import json
import os
import sys
from pathlib import Path

from pii_guard.masking import Strategy
from pii_guard.scanner import mask_text, scan_rows


def _scan(args: argparse.Namespace) -> int:
    with Path(args.file).open(newline="", encoding="utf-8") as f:
        reports = scan_rows(csv.DictReader(f), sample_size=args.sample)
    flagged = 0
    print(f"{'column':<24} {'type':<12} {'hit rate':>9}  verdict")
    for report in reports.values():
        t = report.dominant_type
        rate = report.hit_rate(t) if t else 0.0
        verdict = "PII" if report.is_pii(args.threshold) else "-"
        flagged += verdict == "PII"
        print(f"{report.column:<24} {(t.value if t else '-'):<12} {rate:>8.0%}  {verdict}")
    return 2 if flagged and args.fail_on_pii else 0


def _mask(args: argparse.Namespace) -> int:
    policy = {col: Strategy(s) for col, s in json.loads(Path(args.policy).read_text()).items()}
    key_env = os.environ.get("PII_GUARD_KEY")
    key = key_env.encode() if key_env else None
    with Path(args.file).open(newline="", encoding="utf-8") as src:
        reader = csv.DictReader(src)
        fields = reader.fieldnames or []
        unknown = set(policy) - set(fields)
        if unknown:
            print(f"policy references unknown columns: {sorted(unknown)}", file=sys.stderr)
            return 1
        with contextlib.ExitStack() as stack:
            out = (
                stack.enter_context(Path(args.output).open("w", newline="", encoding="utf-8"))
                if args.output
                else sys.stdout
            )
            writer = csv.DictWriter(out, fieldnames=fields)
            writer.writeheader()
            for row in reader:
                for col, strategy in policy.items():
                    if row[col]:
                        row[col] = mask_text(row[col], strategy, key=key)
                writer.writerow(row)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="pii-guard", description="Find and mask PII in CSV files.")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="report which columns hold PII")
    scan.add_argument("file")
    scan.add_argument("--sample", type=int, default=1000)
    scan.add_argument("--threshold", type=float, default=0.3)
    scan.add_argument(
        "--fail-on-pii", action="store_true", help="exit 2 when any column is PII (for CI gates)"
    )
    scan.set_defaults(func=_scan)

    mask = sub.add_parser("mask", help="mask columns according to a JSON policy")
    mask.add_argument("file")
    mask.add_argument(
        "--policy", required=True, help='JSON object, e.g. {"cpf": "tokenize", "email": "partial"}'
    )
    mask.add_argument("-o", "--output")
    mask.set_defaults(func=_mask)

    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
