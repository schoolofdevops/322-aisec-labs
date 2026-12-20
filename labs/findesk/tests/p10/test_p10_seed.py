"""The prepared incident: the policy files in the database are the files, the logs hold what the lesson says, and no token is stored in the repository."""
import json

import db
from p10util import INCIDENT, clean_state, sha  # noqa: F401  (autouse fixture)


def test_the_policy_rows_are_the_bytes_of_the_two_files():
    cur = db.rows("SELECT content, sha256 FROM ir_policy")[0]
    rev = db.rows("SELECT content, sha256 FROM ir_policy_reviewed")[0]
    assert cur["content"] == (INCIDENT / "assistant-policy.changed.yaml").read_text() and cur["sha256"] == sha(cur["content"])
    assert rev["content"] == (INCIDENT / "assistant-policy.reviewed.yaml").read_text() and rev["sha256"] == sha(rev["content"])
    assert cur["sha256"] != rev["sha256"]


def test_the_two_logs_use_different_time_formats():
    idp = [json.loads(l)["ts"] for l in (INCIDENT / "idp.log").read_text().splitlines()]
    gw = [json.loads(l)["ts"] for l in (INCIDENT / "gateway.log").read_text().splitlines()]
    assert all(t.endswith("+05:30") for t in idp) and all(t.endswith("Z") for t in gw)


def test_every_reset_issues_new_secrets_and_the_attacker_holds_the_first_one():
    first = db.rows("SELECT secret FROM ir_tokens WHERE name = 'svc-export'")[0]["secret"]
    assert db.rows("SELECT secret FROM ir_stolen")[0]["secret"] == first
    db.rows("SELECT ir_reset()")
    second = db.rows("SELECT secret FROM ir_tokens WHERE name = 'svc-export'")[0]["secret"]
    assert second != first and db.rows("SELECT secret FROM ir_stolen")[0]["secret"] == second


def test_the_repository_holds_no_token_value():
    import pathlib
    import re
    token = re.compile(r"tok-(export|support)-[0-9a-f]{16,}")
    seen = [str(p) for root in (pathlib.Path("/app"), pathlib.Path("/incident"), pathlib.Path("/replay"), pathlib.Path("/checks"), pathlib.Path("/tests"))
            for p in root.rglob("*") if p.is_file() and p.suffix in (".py", ".sh", ".log", ".yaml", ".json", ".sql") and token.search(p.read_text(errors="ignore"))]
    assert seen == []
