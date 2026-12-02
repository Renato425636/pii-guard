import random

import pytest
from hypothesis import given
from hypothesis import strategies as st

from pii_guard.validators import cnpj_is_valid, cpf_is_valid, luhn_is_valid
from tests.conftest import fmt_cpf, make_cnpj, make_cpf


@given(st.integers(min_value=0, max_value=2**32))
def test_generated_cpfs_are_valid_in_any_format(seed: int) -> None:
    cpf = make_cpf(random.Random(seed))
    assert cpf_is_valid(cpf)
    assert cpf_is_valid(fmt_cpf(cpf))


@given(st.integers(min_value=0, max_value=2**32))
def test_changing_a_check_digit_invalidates_cpf(seed: int) -> None:
    cpf = make_cpf(random.Random(seed))
    broken = cpf[:-1] + str((int(cpf[-1]) + 1) % 10)
    assert not cpf_is_valid(broken)


@pytest.mark.parametrize("value", ["00000000000", "11111111111", "123", "1234567890a"])
def test_cpf_rejects_trivial_or_malformed(value: str) -> None:
    assert not cpf_is_valid(value)


@given(st.integers(min_value=0, max_value=2**32))
def test_generated_cnpjs_are_valid(seed: int) -> None:
    assert cnpj_is_valid(make_cnpj(random.Random(seed)))


@pytest.mark.parametrize("card", ["4111 1111 1111 1111", "5500-0000-0000-0004", "340000000000009"])
def test_luhn_accepts_test_cards(card: str) -> None:
    assert luhn_is_valid(card)


def test_luhn_rejects_wrong_checksum() -> None:
    assert not luhn_is_valid("4111 1111 1111 1112")
