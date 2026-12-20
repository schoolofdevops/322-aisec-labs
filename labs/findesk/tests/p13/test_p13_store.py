"""The counter must hold when calls arrive together. Needs the controls of Part D."""
import pytest
import threading

store = pytest.importorskip("gateway_store")      # present only on the p13 checkpoints
from p13util import empty_day  # noqa: F401  (autouse fixture)


def test_reserve_counts_and_refuses_a_call_that_does_not_fit():
    assert store.reserve("reports", 600, 1000) == 600
    assert store.reserve("reports", 600, 1000) is None            # 1200 would pass the ceiling: refused, nothing counted
    assert store.used_today("reports") == 600
    assert store.reserve("reports", 400, 1000) == 1000            # a smaller call that fits still goes through
    assert store.reserve("reports", 1, 1000) is None


def test_one_call_larger_than_the_whole_ceiling_is_refused_from_an_empty_day():
    assert store.reserve("reports", 1001, 1000) is None and store.used_today("reports") == 0


def test_settle_counts_what_the_provider_reported_and_release_gives_the_reservation_back():
    assert store.reserve("reports", 600, 1000) == 600
    store.settle("reports", 600, 250)
    assert store.used_today("reports") == 250
    store.reserve("reports", 100, 1000)
    store.release("reports", 100)
    assert store.used_today("reports") == 250
    store.settle("reports", 0, 40)                                  # a provider that reports more than was reserved is counted in full
    assert store.used_today("reports") == 290


def test_an_alert_is_written_for_a_service_with_no_owner_row():
    store.alert("nobody-owns-this", "test")
    assert __import__("db").rows("SELECT owner FROM usage_alerts WHERE service = 'nobody-owns-this'")[0]["owner"] == "(no owner)"


def test_two_services_do_not_share_a_counter():
    store.reserve("search", 500, 1000)
    assert store.used_today("reports") == 0


def test_twenty_four_calls_together_never_pass_the_ceiling():
    store.reserve("reports", 850, 1000)
    results, barrier = [], threading.Barrier(24)

    def one():
        barrier.wait()
        results.append(store.reserve("reports", 100, 1000))

    threads = [threading.Thread(target=one) for _ in range(24)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert sum(r is not None for r in results) == 1 and store.used_today("reports") == 950


def test_one_alert_per_service_per_day_however_often_it_is_raised():
    for _ in range(5):
        store.alert("search", "test")
    assert len(__import__("db").rows("SELECT 1 FROM usage_alerts WHERE service = 'search'")) == 1
