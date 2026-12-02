import random

import pytest
from hypothesis import given
from hypothesis import strategies as st

from pii_guard import PIIType, Strategy, find_all, mask_text, scan_rows
from tests.conftest import KEY, fmt_cpf, make_cnpj, make_cpf


def types(text: str) -> list[PIIType]:
    return [m.pii_type for m in find_all(text)]


def test_finds_each_type_in_free_text(rng: random.Random) -> None:
    cpf = fmt_cpf(make_cpf(rng))
    text = (
        f"Cliente {cpf}, e-mail ana.souza@example.com, tel (11) 98765-4321, "
        f"cartão 4111 1111 1111 1111, empresa {make_cnpj(rng)}."
    )
    assert types(text) == [PIIType.CPF, PIIType.EMAIL, PIIType.PHONE_BR, PIIType.CREDIT_CARD, PIIType.CNPJ]


def test_invalid_cpf_shaped_number_is_ignored() -> None:
    assert types("pedido 123.456.789-00") == []


def test_cnpj_is_not_also_reported_as_phone(rng: random.Random) -> None:
    assert types(make_cnpj(rng)) == [PIIType.CNPJ]


@given(st.integers(min_value=0, max_value=2**32), st.sampled_from(list(Strategy)))
def test_masked_text_never_contains_the_original(seed: int, strategy: Strategy) -> None:
    cpf = fmt_cpf(make_cpf(random.Random(seed)))
    masked = mask_text(f"cpf {cpf} fim", strategy, key=KEY)
    assert cpf not in masked
    assert masked.startswith("cpf ") and masked.endswith(" fim")


def test_tokens_are_deterministic_and_format_independent(rng: random.Random) -> None:
    raw = make_cpf(rng)
    a = mask_text(raw, Strategy.TOKENIZE, key=KEY)
    b = mask_text(fmt_cpf(raw), Strategy.TOKENIZE, key=KEY)
    assert a == b
    assert a.startswith("tok_cpf_")


def test_tokens_change_with_the_key(rng: random.Random) -> None:
    raw = make_cpf(rng)
    assert mask_text(raw, Strategy.TOKENIZE, key=KEY) != mask_text(raw, Strategy.TOKENIZE, key=b"x" * 32)


def test_tokenize_without_key_fails_loudly(rng: random.Random) -> None:
    with pytest.raises(ValueError, match="key"):
        mask_text(make_cpf(rng), Strategy.TOKENIZE)


def test_short_keys_are_rejected(rng: random.Random) -> None:
    with pytest.raises(ValueError, match="32 bytes"):
        mask_text(make_cpf(rng), Strategy.TOKENIZE, key=b"short")


def test_partial_keeps_useful_suffix() -> None:
    assert mask_text("4111 1111 1111 1111", Strategy.PARTIAL) == "**** **** **** 1111"
    assert mask_text("ana.souza@example.com", Strategy.PARTIAL) == "a***@example.com"


def test_strategy_per_type(rng: random.Random) -> None:
    cpf = make_cpf(rng)
    out = mask_text(
        f"{cpf} ana@example.com",
        {PIIType.CPF: Strategy.HASH, PIIType.EMAIL: Strategy.REDACT},
    )
    assert out.startswith("sha256:") and out.endswith("[EMAIL]")


def test_scan_rows_flags_pii_columns(rng: random.Random) -> None:
    rows = [
        {"id": str(i), "cpf": make_cpf(rng), "email": f"u{i}@example.com", "city": "Campinas"}
        for i in range(50)
    ]
    reports = scan_rows(rows)
    flagged = {c for c, r in reports.items() if r.is_pii()}
    assert flagged == {"cpf", "email"}
    assert reports["cpf"].hit_rate(PIIType.CPF) == 1.0
