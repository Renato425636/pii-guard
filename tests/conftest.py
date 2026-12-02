import random

import pytest


def make_cpf(rng: random.Random) -> str:
    """Generate a syntactically valid, synthetic CPF."""
    base = [rng.randint(0, 9) for _ in range(9)]
    if len(set(base)) == 1:
        base[0] = (base[0] + 1) % 10
    for position in (9, 10):
        total = sum(base[i] * (position + 1 - i) for i in range(position))
        base.append((total * 10) % 11 % 10)
    return "".join(map(str, base))


def make_cnpj(rng: random.Random) -> str:
    base = [rng.randint(0, 9) for _ in range(8)] + [0, 0, 0, 1]
    w1 = [5, 4, 3, 2, 9, 8, 7, 6, 5, 4, 3, 2]
    for weights in (w1, [6, *w1]):
        r = sum(d * w for d, w in zip(base, weights, strict=False)) % 11
        base.append(0 if r < 2 else 11 - r)
    return "".join(map(str, base))


def fmt_cpf(d: str) -> str:
    return f"{d[:3]}.{d[3:6]}.{d[6:9]}-{d[9:]}"


@pytest.fixture
def rng() -> random.Random:
    return random.Random(42)


KEY = b"k" * 32
