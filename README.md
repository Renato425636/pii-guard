# pii-guard

[![ci](https://github.com/Renato425636/pii-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/Renato425636/pii-guard/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-3776AB?logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/core%20dependencies-0-success)
![License](https://img.shields.io/badge/license-MIT-informational)

<img src="docs/cover.png" alt="pii-guard" width="100%">

Find, mask and tokenize personal data in text and tables, with Brazilian identifiers treated as first-class: **CPF and CNPJ are validated by their check digits**, not just matched by shape.

```python
from pii_guard import Strategy, mask_text

mask_text("Cliente 529.982.247-25, e-mail ana@example.com", Strategy.REDACT)
# 'Cliente [CPF], e-mail [EMAIL]'
```

## Why another PII library

Most open-source detectors are built for US data and match Brazilian ids with a bare `\d{11}` regex. That flags order numbers, phone numbers and timestamps as CPFs. Data teams then either drown in false positives or turn the check off. pii-guard confirms every CPF, CNPJ and card number with its checksum before reporting it, so a hit means something.

## What it does

| Capability | Detail |
|---|---|
| Detect | CPF, CNPJ (check digits), payment cards (Luhn), e-mail, Brazilian phone numbers, in any formatting (`529.982.247-25` and `52998224725` are the same CPF) |
| Mask | `redact` → `[CPF]` · `partial` → `***.***.***-25` · `hash` → `sha256:…` · `tokenize` → `tok_cpf_…` |
| Tokenize | Keyed HMAC-SHA256: deterministic (same value + same key = same token), so tables stay joinable without exposing the value. Keys under 32 bytes are rejected. |
| Profile tables | Sample rows and report which columns hold PII and at what rate |
| pandas | `profile(df)` and `apply_policy(df, {"cpf": Strategy.TOKENIZE})` |
| CLI | `pii-guard scan file.csv --fail-on-pii` exits with code 2, so it can gate a CI pipeline |

## Choosing a strategy

| Strategy | Joinable | Reversible | Good for |
|---|---|---|---|
| `redact` | no | no | logs, support tickets, free text |
| `partial` | no | no | screens where a person confirms "the card ending 1111" |
| `hash` | yes | no | analytics joins inside one system |
| `tokenize` | yes | no | joins across systems that share a managed key |

`hash` without a salt is vulnerable to dictionary attacks: there are only about a billion CPFs, so an attacker can hash them all. Use `tokenize` with a key from your secret manager whenever the output leaves a trusted boundary.

## Install

```bash
pip install "pii-guard[pandas] @ git+https://github.com/Renato425636/pii-guard"
```

## Usage

### Scan a CSV before it lands in the lake

```bash
$ pii-guard scan customers.csv
column                   type         hit rate  verdict
customer_id              -                  0%  -
cpf                      cpf              100%  PII
email                    email            100%  PII
state                    -                  0%  -
```

### Mask by policy

```bash
echo '{"cpf": "tokenize", "email": "partial"}' > policy.json
export PII_GUARD_KEY="$(gcloud secrets versions access latest --secret=pii-token-key)"
pii-guard mask customers.csv --policy policy.json -o customers_masked.csv
```

A policy that names a column the file does not have fails instead of silently skipping it, so renaming a column upstream cannot quietly turn protection off.

### In pandas

```python
from pii_guard import Strategy
from pii_guard.dataframe import apply_policy, profile

report = profile(df)  # which columns are PII
masked = apply_policy(df, {"cpf": Strategy.TOKENIZE}, key=key)
```

### Add your own detector

```python
import re
from pii_guard import DEFAULT_DETECTORS, Detector, PIIType, find_all

CONTRACT = Detector(PIIType.CPF, re.compile(r"CT-\d{8}"))  # reuse a type or extend the enum
find_all(text, (*DEFAULT_DETECTORS, CONTRACT))
```

## Design notes

- **Zero runtime dependencies** in the core. pandas is an optional extra.
- **Overlap resolution is ordered.** CNPJ runs before CPF and cards before phones, so a 14-digit CNPJ is never also reported as a phone number.
- **Normalisation before hashing.** `529.982.247-25` and `52998224725` produce the same hash and token, so the same person joins across sources that format ids differently.

## Quality

- Unit tests plus **property-based tests** (Hypothesis): every generated valid CPF and CNPJ is detected in any format, changing a check digit always invalidates it, and masked text never contains the original value under any strategy.
- Coverage gate at 90%, `ruff`, `mypy --strict`, CI on Python 3.11 to 3.13.

```bash
pip install -e ".[dev]"
pytest && ruff check . && mypy
```

All test data is synthetic and generated at runtime.

## Related writing

- [Removing PII from analytical queries without slowing teams down](https://renato425636.github.io/blog/pii-nas-consultas/)

## Author

**Renato Parente**, Data Engineer · São Paulo, Brazil

[Portfolio](https://renato425636.github.io/) · [Blog](https://renato425636.github.io/blog/) · [LinkedIn](https://linkedin.com/in/renato-assis-schiavon-parente) · [GitHub](https://github.com/Renato425636) · renatoassisparente@gmail.com

## License

MIT
