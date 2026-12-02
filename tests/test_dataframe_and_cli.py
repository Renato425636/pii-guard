import csv
import json
import random
from pathlib import Path

import pandas as pd
import pytest

from pii_guard import Strategy
from pii_guard.cli import main
from pii_guard.dataframe import apply_policy, profile
from tests.conftest import KEY, make_cpf


@pytest.fixture
def frame(rng: random.Random) -> pd.DataFrame:
    return pd.DataFrame(
        {
            "customer_id": [f"c{i}" for i in range(20)],
            "cpf": [make_cpf(rng) for _ in range(20)],
            "email": [f"user{i}@example.com" for i in range(20)],
            "state": ["SP"] * 20,
        }
    )


def test_profile_finds_pii_columns(frame: pd.DataFrame) -> None:
    flagged = {c for c, r in profile(frame).items() if r.is_pii()}
    assert flagged == {"cpf", "email"}


def test_apply_policy_masks_only_listed_columns(frame: pd.DataFrame) -> None:
    out = apply_policy(frame, {"cpf": Strategy.TOKENIZE, "email": Strategy.PARTIAL}, key=KEY)
    assert out["cpf"].str.startswith("tok_cpf_").all()
    assert out["email"].str.contains(r"\*\*\*@").all()
    assert out["state"].equals(frame["state"])
    assert frame["cpf"].iloc[0] != out["cpf"].iloc[0], "input frame must not be modified"


def test_apply_policy_rejects_unknown_columns(frame: pd.DataFrame) -> None:
    with pytest.raises(KeyError, match="cpf_old"):
        apply_policy(frame, {"cpf_old": Strategy.REDACT})


def test_cli_scan_and_mask(tmp_path: Path, frame: pd.DataFrame, capsys: pytest.CaptureFixture[str]) -> None:
    src = tmp_path / "customers.csv"
    frame.to_csv(src, index=False)

    assert main(["scan", str(src), "--fail-on-pii"]) == 2
    assert "PII" in capsys.readouterr().out

    policy = tmp_path / "policy.json"
    policy.write_text(json.dumps({"cpf": "hash", "email": "redact"}))
    out = tmp_path / "masked.csv"
    assert main(["mask", str(src), "--policy", str(policy), "-o", str(out)]) == 0

    rows = list(csv.DictReader(out.open()))
    assert all(r["cpf"].startswith("sha256:") for r in rows)
    assert all(r["email"] == "[EMAIL]" for r in rows)
    assert main(["scan", str(out), "--fail-on-pii"]) == 0
