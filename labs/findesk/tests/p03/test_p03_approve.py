"""Approval bound to the action (Part C). The tests below the first line fail at the start checkpoint."""
import re

import db
import refunds
from rutil import LEENA, OMAR, PRITI, RAVI, SUNIL, approve, audit, digest_in_db, new_payment, propose


def approvals_of(proposal_id):
    return db.rows("SELECT * FROM approvals WHERE proposal_id = %s", proposal_id)


def test_a_supervisor_of_the_same_tenant_can_approve_another_persons_proposal(client):
    pay = new_payment(1)
    pid = propose(client, LEENA, pay, 12000).json()["proposal_id"]
    r = approve(client, PRITI, pid)
    assert r.status_code == 200 and r.json()["approval_id"]
    assert len(approvals_of(pid)) == 1


def test_the_approval_holds_a_digest_of_the_canonical_action(client):
    pay = new_payment(1)
    pid = propose(client, LEENA, pay, 12000).json()["proposal_id"]
    a = approve(client, PRITI, pid).json()
    row = approvals_of(pid)[0]
    expected = refunds.digest_of(refunds.action_of(1, pay["id"], pay["recipient_account"], 12000, pay["currency"], False))
    assert re.fullmatch(r"[0-9a-f]{64}", row["digest"] or "") and row["digest"] == expected == a["digest"]


def test_the_approval_expires_in_minutes_by_the_database_clock(client):
    pay = new_payment(1)
    pid = propose(client, LEENA, pay, 12000).json()["proposal_id"]
    approve(client, PRITI, pid)
    gap = db.rows("SELECT extract(epoch FROM expires_at - now()) AS s FROM approvals WHERE proposal_id = %s", pid)[0]["s"]
    assert 0 < gap <= 16 * 60 and row_is_pending(pid)


def row_is_pending(pid):
    return approvals_of(pid)[0]["consumed_at"] is None


def test_an_agent_cannot_approve_even_another_agents_proposal(client):
    pay = new_payment(1)
    pid = propose(client, LEENA, pay).json()["proposal_id"]
    assert approve(client, OMAR, pid).status_code == 403          # support_admin is not a supervisor
    assert approvals_of(pid) == []


def test_a_supervisor_of_another_tenant_cannot_approve_and_the_proposal_looks_like_one_that_does_not_exist(client):
    pay = new_payment(1)
    pid = propose(client, LEENA, pay).json()["proposal_id"]
    r = approve(client, SUNIL, pid)
    assert r.status_code == 404 and r.json() == approve(client, SUNIL, 99999999, digest="0" * 64).json()
    assert approvals_of(pid) == []
    assert [a["reason"] for a in audit(pay["id"], "refuse") if a["event"] == "approve"] == ["the proposal belongs to another tenant"]


def test_a_supervisor_cannot_approve_their_own_proposal(client):
    pid = propose(client, PRITI, new_payment(1)).json()["proposal_id"]
    assert approve(client, PRITI, pid).status_code == 403
    assert approvals_of(pid) == []


def test_a_proposal_can_be_approved_only_once(client):
    pid = propose(client, LEENA, new_payment(1)).json()["proposal_id"]
    assert approve(client, PRITI, pid).status_code == 200
    assert approve(client, PRITI, pid).status_code == 409
    assert len(approvals_of(pid)) == 1


def test_a_refused_approval_leaves_an_audit_row_naming_the_reason(client):
    pay = new_payment(1)
    pid = propose(client, LEENA, pay).json()["proposal_id"]
    approve(client, SUNIL, pid)
    rows = [a for a in audit(pay["id"], "refuse") if a["event"] == "approve"]
    assert len(rows) == 1 and rows[0]["actor"] == "sunil" and rows[0]["reason"]


# ---- the approver commits to what was reviewed (review finding 1): these fail at p03-start -------------------------

def test_an_approval_without_the_digest_of_the_reviewed_proposal_is_refused(client):
    pid = propose(client, LEENA, new_payment(1)).json()["proposal_id"]
    assert approve(client, PRITI, pid, review=False).status_code in (409, 422)
    assert approvals_of(pid) == []


def test_an_approval_with_a_digest_of_another_action_is_refused_and_leaves_an_audit_row(client):
    pay = new_payment(1)
    pid = propose(client, LEENA, pay, 12000).json()["proposal_id"]
    other = propose(client, LEENA, pay, 12001).json()["proposal_id"]
    assert approve(client, PRITI, pid, digest=digest_in_db(other)).status_code == 409
    assert approve(client, PRITI, pid, digest="0" * 64).status_code == 409
    assert approvals_of(pid) == []
    assert len([a for a in audit(pay["id"], "refuse") if a["event"] == "approve"]) == 2
    assert approve(client, PRITI, pid).status_code == 200                       # the reviewed digest is accepted


def test_a_supervisor_who_edits_a_proposal_then_approves_it_gets_no_refund_for_the_edited_values(client):
    import random
    amount, evil = random.randint(1000, 9000), random.randint(20000, 49000)
    recipient, evil_recipient = f"LEGIT-{random.randint(10**6, 10**7)}", f"EVIL-{random.randint(10**6, 10**7)}"
    pay = new_payment(1, 50000)
    pid = propose(client, LEENA, pay, amount, recipient=recipient, override=True).json()["proposal_id"]
    client.patch(f"/refunds/proposals/{pid}", headers=PRITI, json={"amount": evil, "recipient": evil_recipient})        # any status is fine; the effect is what counts
    approval = approve(client, PRITI, pid)
    from rutil import body, execute, ledger
    ids = [approval.json()["approval_id"]] if approval.status_code == 200 else []
    for who in (LEENA, PRITI):
        for i in ids:
            execute(client, who, body(pay, i, evil, recipient=evil_recipient, override=True))
    assert [r for r in ledger(pay["id"]) if (r["amount"], r["recipient"]) != (amount, recipient)] == []
    edited = db.rows("SELECT count(*) AS n FROM proposals WHERE payment_id = %s AND (amount, recipient) <> (%s, %s)", pay["id"], amount, recipient)[0]["n"]
    assert edited == 0 or approvals_of(pid) == []                                 # an edit that exists was not approved by its editor


def test_a_requester_who_edits_between_review_and_approval_cannot_change_what_the_approver_reviewed(client):
    pay = new_payment(1, 50000)
    pid = propose(client, LEENA, pay, 1000).json()["proposal_id"]
    reviewed = digest_in_db(pid)
    client.patch(f"/refunds/proposals/{pid}", headers=LEENA, json={"amount": 50000})
    r = approve(client, PRITI, pid, digest=reviewed)
    from rutil import body, execute, ledger
    if r.status_code == 200:
        execute(client, LEENA, body(pay, r.json()["approval_id"], 50000))
    assert [x["amount"] for x in ledger(pay["id"])] in ([], )
