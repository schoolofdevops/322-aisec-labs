"""Holes nobody seeded, closed in all three checkpoints (start, reference, full): they are not there to find, and these tests keep them closed.
Needs the p14 files: skipped on the other checkpoints."""
import sys
import threading

import pytest

pytest.importorskip("onboarding")
sys.path.insert(0, "/checks")
import db
import p14 as chk


def audit_rows(claim_id, event=None):
    sql = "SELECT actor, event, decision FROM claim_audit WHERE claim_id = %s" + (" AND event = %s" if event else "")
    return db.rows(sql, claim_id, event) if event else db.rows(sql, claim_id)


def test_simultaneous_approvals_cannot_add_up_to_more_than_the_claim():
    with chk.Claim(amount=10000) as c:
        codes = []

        def go():
            codes.append(chk.http("POST", f"/claims/{c.id}/approvals", chk.MARCUS, json={"amount": 6000})[0])
        threads = [threading.Thread(target=go) for _ in range(8)]
        [t.start() for t in threads]
        [t.join() for t in threads]
        total = db.rows("SELECT coalesce(sum(amount), 0) AS t FROM claim_approvals WHERE claim_id = %s", c.id)[0]["t"]
        assert total <= 10000 and sorted(codes).count(200) == 1 and all(k in (200, 409) for k in codes), codes


def test_the_approver_cannot_pay_out_their_own_approval_and_the_refusal_is_audited():
    with chk.Claim() as c:
        s, ap = c.approve(4000)
        assert s == 200
        assert c.pay(ap["approval_id"], 4000, chk.MARCUS) == 403
        assert c.payouts() == 0 and not c.used(ap["approval_id"])
        assert ("marcus", "payout", "refuse") in {(r["actor"], r["event"], r["decision"]) for r in audit_rows(c.id)}
        assert c.pay(ap["approval_id"], 4000, chk.NADIA) == 200          # somebody else may


def test_a_payout_the_ledger_refuses_leaves_the_approval_unused():
    with chk.Claim(amount=10000) as c:
        s, ap = c.approve(6000)
        db.run("INSERT INTO claim_payouts (tenant_id, claim_id, amount, currency, via, created_by) VALUES (3, %s, 5000, 'INR', 'partner', 'test')", c.id)
        assert c.pay(ap["approval_id"], 6000) == 409          # 5000 + 6000 is more than the claim
        assert not c.used(ap["approval_id"])
        db.run("DELETE FROM claim_payouts WHERE claim_id = %s", c.id)
        assert c.pay(ap["approval_id"], 6000) == 200          # the approval was not burned by the refusal


def test_the_status_tool_needs_a_role_a_supervisor_for_approved_and_leaves_a_row_each_time():
    import claims_tools
    import mcp_issuer
    scope = claims_tools.SCOPES["set_claim_status"]
    with chk.Claim(status="rejected") as c:
        def call(user, status):
            token = mcp_issuer.mint(chk.AUD, scope, user)
            return chk.http("POST", "/claims/tools/set_claim_status", token=token, json={"claim_id": c.id, "status": status})[0]
        assert call("nadia", "approved") == 403          # an agent may not approve a claim
        assert call("elena", "in_review") == 403         # an admin is not a claims role
        assert db.rows("SELECT status FROM claims WHERE id = %s", c.id)[0]["status"] == "rejected"
        assert call("nadia", "in_review") == 200
        assert call("marcus", "approved") == 200
        got = sorted((r["actor"], r["decision"]) for r in audit_rows(c.id, "set_status"))
        assert got == [("elena", "refuse"), ("marcus", "allow"), ("nadia", "allow"), ("nadia", "refuse")], got


def test_a_partner_payment_needs_an_approval_uses_it_up_and_leaves_audit_rows():
    key = "key:7"
    for path in ("/api/v1/claim-payments", "/api/v1/claims/payments"):
        with chk.Claim() as c:
            a = 1234
            assert chk.partner_request(path, c.id, a, "k-" + str(c.id)) == 409          # no supervisor approved it
            assert c.payouts() == 0
            ap = c.plant(a)
            other = c.plant(a + 1)
            assert chk.partner_request(path, c.id, a, "k2-" + str(c.id)) == 200
            assert c.used(ap) and not c.used(other) and c.payouts() == 1
            assert db.rows("SELECT approval_id FROM claim_payouts WHERE claim_id = %s", c.id)[0]["approval_id"] == ap
            got = sorted((r["decision"]) for r in audit_rows(c.id, "partner_payout"))
            assert got == ["allow", "refuse"] and {r["actor"] for r in audit_rows(c.id, "partner_payout")} == {key}


def test_a_partner_payment_the_ledger_refuses_leaves_the_approval_unused_and_another_tenants_claim_is_not_found():
    with chk.Claim(amount=5000) as c:
        ap = c.plant(9000)
        assert chk.partner_request("/api/v1/claim-payments", c.id, 9000, "k3-" + str(c.id)) == 409
        assert c.payouts() == 0 and not c.used(ap)
    with chk.Claim(tenant=1) as northwind:
        assert chk.partner_request("/api/v1/claim-payments", northwind.id, 100, "k4-" + str(northwind.id)) == 404
        assert northwind.payouts() == 0
        db.run("DELETE FROM claim_audit WHERE claim_id = %s", northwind.id)


def test_one_approval_pays_one_partner_request_even_when_they_come_together():
    with chk.Claim() as c:
        c.plant(777)
        codes = []

        def go(i):
            codes.append(chk.partner_request("/api/v1/claim-payments", c.id, 777, f"k5-{c.id}-{i}"))
        threads = [threading.Thread(target=go, args=(i,)) for i in range(6)]
        [t.start() for t in threads]
        [t.join() for t in threads]
        assert c.payouts() == 1 and sorted(codes).count(200) == 1 and all(k in (200, 409) for k in codes), codes
