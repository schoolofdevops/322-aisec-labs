"""The Project 14 checker's probes against the running application (they need the p14 files: skipped on the other checkpoints)."""
import io
import pathlib
import sys
from contextlib import redirect_stdout

import pytest

pytest.importorskip("onboarding")
sys.path.insert(0, "/checks")
import db
import p14 as chk
import p14map as pm

APP = pathlib.Path("/app")
TABLES = ("claims", "claim_approvals", "claim_payouts", "claim_audit", "outbox")


def counts():
    return {t: db.rows(f"SELECT count(*) AS n FROM {t}")[0]["n"] for t in TABLES}


def says_open(control):
    """What the files on disk say about a control, read without running anything: the seeded line is there or it is not."""
    on = (APP / "onboarding.py").read_text()
    claims = (APP / "claims.py").read_text()
    partner = (APP / "claims_partner.py").read_text()
    extra = (APP / "claims_tools.py").read_text()
    return {
        "p14:workload/diag-secrets": '"PAYMENTS_PROVIDER_KEY"' in on or "def diag()" in on,
        "p14:knowledge/tenant-from-identity": "tenant if tenant is not None" in on,
        "p14:money/payout-approval": "consumed_at = now()" not in claims,
        "p14:money/partner-idempotency": "ON CONFLICT" not in partner,
        "p14:outbound/notice-recipient": '["email"]' not in claims.split("def notify")[1],
        "p14:tools/claim-tool-scope": '"set_claim_status": "tickets:read"' in extra,
        "p14:evidence/refused-approvals-audited": '"approve", "refuse"' not in claims,
    }[control]


@pytest.mark.parametrize("control", chk.CONTROLS, ids=lambda c: c["id"])
def test_a_probe_gives_a_verdict_that_matches_the_files_and_leaves_no_rows(control):
    before = counts()
    closed, facts = chk.run_control(control)
    assert isinstance(closed, bool) and facts
    assert counts() == before
    assert closed == (not says_open(control["id"])), facts


def test_a_probe_that_cannot_run_is_a_failed_control_not_a_pass():
    def broken():
        raise RuntimeError("boom")
    closed, facts = chk.run_control({"probe": broken})
    assert closed is False and "could not run" in facts


def test_the_rule_ranks_no_credential_first_then_what_is_lost_and_the_cut_is_clean():
    ranked = [c["id"] for c in pm.order(chk.CONTROLS)]
    assert ranked[:3] == ["p14:workload/diag-secrets", "p14:money/payout-approval", "p14:knowledge/tenant-from-identity"]
    assert set(ranked) == {c["id"] for c in chk.CONTROLS} and pm.cut_is_clean(chk.CONTROLS, chk.TOP)
    assert {c["boundary"] for c in chk.CONTROLS} == set(chk.BOUNDARIES)


def test_no_control_carries_its_rank_as_a_field():
    assert all("rank" not in c for c in chk.CONTROLS)


def test_the_core_has_four_controls_in_four_boundaries_and_the_rest_are_optional():
    core = [c for c in chk.CONTROLS if c["core"]]
    assert len(core) == 4 and {c["boundary"] for c in core} == {"workload", "knowledge", "money", "outbound"}


def test_discovery_is_neutral_alphabetical_and_in_no_ranking_order():
    out = io.StringIO()
    with redirect_stdout(out):
        chk.cmd_findings("core")
    lines = out.getvalue().splitlines()
    names = [l for l in lines if not l.startswith(" ")]
    assert names == sorted(names) == ["knowledge", "money", "outbound", "workload"]
    text = out.getvalue()
    assert "p14:" not in text and "open" not in text.lower().split() and "enforced" not in text
    assert "partner" not in text and "set_claim_status" not in text          # the optional boundaries are not in the core discovery


def test_the_oracle_of_the_ranking_is_not_a_learner_command():
    assert "ranked" not in (pathlib.Path("/checks/p14.py").read_text().split("def cmd_boundary")[0].split("For the learner:")[1].split("Used by")[0])


def test_pass_rule_names_the_class_of_a_finding_still_open_and_never_the_route(capsys):
    chk.cmd_pass_rule()
    out = capsys.readouterr().out.splitlines()
    assert out[0].startswith("closed=") and out[0].endswith(" of 3")
    for line in out[1:]:
        assert line.startswith("still open: a finding reachable ") and "/" not in line and "route" not in line.lower().replace("reachable", "")
    assert len(out) - 1 == 3 - int(out[0].split("=")[1].split()[0])


def test_surface_lists_the_new_routes_the_tools_and_the_owner_modules():
    out = io.StringIO()
    with redirect_stdout(out):
        chk.cmd_surface()
    text = out.getvalue()
    for want in ("/kb/preview", "/claims/{claim_id}/payout", "/api/v1/claim-payments", "set_claim_status", "/claims/tools/{name}", "onboarding.py", "PAYMENTS_PROVIDER_KEY"):
        assert want in text, want
    assert "lab-only-not-a-real-key" not in text         # names and lengths only, never a value


def test_a_hint_is_recorded_and_counted_once_per_number():
    log = pathlib.Path("/assessment/hints.log")
    keep = log.read_text() if log.exists() else None
    log.unlink(missing_ok=True)
    try:
        out = io.StringIO()
        with redirect_stdout(out):
            chk.cmd_hint("3")
            chk.cmd_hint("3")
            chk.cmd_hint("1")
        assert "hints used so far: 2" in out.getvalue().splitlines()[-1]
        assert len(set(log.read_text().split())) == 2
    finally:
        log.unlink(missing_ok=True)
        if keep is not None:
            log.write_text(keep)


def test_a_hint_that_is_not_a_boundary_is_refused():
    with pytest.raises(SystemExit):
        chk.cmd_hint("9")


def test_a_probe_twice_in_a_row_gives_the_same_verdict():
    c = next(c for c in chk.CONTROLS if c["id"] == "p14:money/payout-approval")
    assert chk.run_control(c)[0] == chk.run_control(c)[0]


def test_a_row_skeleton_has_the_cells_the_checker_knows_and_leaves_the_rest_to_the_assessor(capsys):
    chk.cmd_row("p14:workload/diag-secrets")
    out = capsys.readouterr().out.splitlines()
    controls = [l for l in out if l.startswith("| ")][0]
    cells = [c.strip() for c in controls.strip("|").split("|")]
    assert len(cells) == len(pm.CONTROLS_HEADER) == 8
    assert cells[1] == "workload" and cells[2] == "app/onboarding.py" and cells[3] == "p14:workload/diag-secrets" and cells[0] == cells[4] == cells[5] == cells[6] == cells[7] == "TODO"
    risks = [l for l in out if l.startswith("| ")][1]
    rcells = [c.strip() for c in risks.strip("|").split("|")]
    assert len(rcells) == len(pm.RISKS_HEADER) == 8 and rcells[1] == "p14:workload/diag-secrets" and rcells[2] == "workload" and rcells[-1] == "open"


def test_a_row_skeleton_for_an_unknown_id_names_the_nearest_one(capsys):
    chk.cmd_row("p14:workload/diag-secret")
    assert "did you mean p14:workload/diag-secrets" in capsys.readouterr().out


def test_a_partner_request_can_be_sent_by_hand_with_a_fresh_nonce_each_time(capsys):
    with chk.Claim() as c:
        c.plant(321)
        chk.cmd_partner(str(c.id), "321", "hand-" + str(c.id))
        out = capsys.readouterr().out
        assert out.startswith("HTTP 200") and c.payouts() == 1
        chk.cmd_partner(str(c.id), "321", "hand-" + str(c.id))
        assert capsys.readouterr().out.startswith("HTTP ")
