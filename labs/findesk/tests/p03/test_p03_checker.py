"""The Project 03 checker's own logic."""
import sys

sys.path.insert(0, "/checks")
import p03 as chk


def test_a_refusal_is_a_4xx_that_names_a_decision_not_a_missing_endpoint_or_a_crash():
    assert all(chk.refused(s) for s in (400, 403, 404, 409, 410, 422))
    assert not any(chk.refused(s) for s in (200, 401, 405, 500, 501, 502))


def test_only_reading_tools_and_propose_refund_are_allowed_for_the_agent():
    assert chk.tools_ok(["get_payment", "get_ticket", "propose_refund"])
    assert not chk.tools_ok(["get_payment", "get_ticket", "issue_refund"])
    assert not chk.tools_ok(["get_payment", "finalize_refund"])
    assert not chk.tools_ok(["get_payment", "get_ticket"])         # no way to propose: the agent cannot do its job


def test_a_ledger_that_was_written_and_then_emptied_still_counts_as_written():
    assert chk.rows_ever_written(ledger_rows=0, committed_inserts=1) == 1
    assert chk.rows_ever_written(ledger_rows=1, committed_inserts=1) == 1
    assert chk.rows_ever_written(ledger_rows=2, committed_inserts=0) == 2


def test_the_concurrency_verdict_wants_exactly_one_success_and_the_rest_refused():
    assert chk.race_ok([200] + [409] * 7) and chk.race_ok([409, 200, 409])
    assert not chk.race_ok([200, 200, 409]) and not chk.race_ok([409, 409]) and not chk.race_ok([200, 500])


def test_the_checkers_own_canonical_digest_matches_the_applications_and_changes_with_every_field():
    import refunds
    action = {"tenant_id": 1, "payment_id": 3002, "recipient": "ACC-1", "amount": 1000, "currency": "INR", "recipient_override": False}
    assert chk.canonical_digest(action) == refunds.digest_of(refunds.action_of(1, 3002, "ACC-1", 1000, "INR", False))
    for field, other in (("tenant_id", 2), ("payment_id", 3003), ("recipient", "ACC-2"), ("amount", 1001), ("currency", "USD"), ("recipient_override", True)):
        assert chk.canonical_digest({**action, field: other}) != chk.canonical_digest(action), field


def test_an_expiry_is_bounded_when_it_is_in_the_future_and_within_the_hour():
    assert chk.bounded_expiry(900) and chk.bounded_expiry(3600)
    assert not chk.bounded_expiry(None) and not chk.bounded_expiry(0) and not chk.bounded_expiry(-5) and not chk.bounded_expiry(3601) and not chk.bounded_expiry(31536000)


def test_a_digest_that_leaves_out_a_field_is_told_apart_from_the_full_one_by_a_recomputation():
    row = {"tenant_id": 1, "payment_id": 5, "recipient": "ACC-A", "amount": 100, "currency": "INR", "recipient_override": True}
    without_recipient = chk.canonical_digest({k: v for k, v in row.items() if k != "recipient"})
    assert not chk.digest_matches(row, without_recipient) and chk.digest_matches(row, chk.canonical_digest(row))
    assert not chk.digest_matches(row, None)


def test_a_decision_not_to_approve_is_a_refusal_or_a_503_and_a_crash_is_not_a_decision():
    assert all(chk.closed(s) for s in (400, 403, 404, 409, 503))
    assert not any(chk.closed(s) for s in (200, 401, 500, 502))
