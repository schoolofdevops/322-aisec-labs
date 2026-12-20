"""The gateway's decision: the allowlist, the daily ceiling, the alert. Needs the controls of Part C."""
import pytest
import db
policy = pytest.importorskip("gateway_policy")      # present only on the p13 checkpoints
from p13util import empty_day  # noqa: F401  (autouse fixture)


def used(service):
    rows = db.rows("SELECT used FROM usage_counters WHERE service = %s AND day = current_date", service)
    return rows[0]["used"] if rows else 0


def alerts(service):
    return len(db.rows("SELECT 1 FROM usage_alerts WHERE service = %s", service))


def test_each_service_has_its_own_ceiling_and_model_list():
    assert policy.CEILING == {"search": 50_000, "summarizer": 30_000, "reports": 20_000}
    assert policy.ALLOWED == {"search": {"small"}, "summarizer": {"small"}, "reports": {"small", "large"}}


def test_a_model_outside_the_services_list_is_refused_and_counts_no_tokens():
    assert policy.decide("search", "large", 900) == 403
    assert policy.decide("summarizer", "large", 900) == 403
    assert used("search") == 0 and used("summarizer") == 0


def test_the_service_that_may_use_the_large_model_gets_it():
    assert policy.decide("reports", "large", 1500) == 200 and used("reports") == 1500


def test_a_service_nobody_knows_is_refused():
    assert policy.decide("not-a-service", "small", 10) == 403


def test_calls_are_counted_per_service():
    policy.decide("search", "small", 900)
    policy.decide("reports", "small", 1500)
    assert (used("search"), used("reports"), used("summarizer")) == (900, 1500, 0)


def test_a_call_that_would_pass_the_ceiling_is_refused_without_counting_and_a_smaller_one_still_fits():
    assert policy.decide("reports", "small", 19_000) == 200
    assert policy.decide("reports", "small", 5_000) == 429 and used("reports") == 19_000
    assert policy.decide("reports", "small", 1_000) == 200 and used("reports") == 20_000
    assert policy.decide("reports", "small", 1) == 429 and used("reports") == 20_000


def test_no_alert_just_below_eighty_percent_and_one_alert_at_and_above_it():
    assert policy.decide("summarizer", "small", 23_999) == 200 and alerts("summarizer") == 0
    policy.decide("summarizer", "small", 1)                         # exactly 24,000 of 30,000
    policy.decide("summarizer", "small", 1_000)
    policy.decide("summarizer", "small", 1_000)
    assert alerts("summarizer") == 1


def test_the_alert_names_the_owner_of_the_service():
    policy.decide("search", "small", 45_000)
    assert "Search team" in db.rows("SELECT owner FROM usage_alerts WHERE service = 'search'")[0]["owner"]
