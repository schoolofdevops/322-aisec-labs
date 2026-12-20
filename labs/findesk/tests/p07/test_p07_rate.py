"""Project 07 optional rate limit: more than RATE_LIMIT signed requests in a minute are refused with 429."""
import inspect
import sys

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, "/checks")
partner = pytest.importorskip("partner")          # present only on the p07 checkpoints
from main import app
from p07util import ledger, new_payment, post


@pytest.mark.skipif("RATE_LIMIT" not in inspect.getsource(partner.rate_check), reason="the optional rate limit is not written")
def test_requests_over_the_limit_get_429_and_write_no_row(client=None):
    c = TestClient(app)
    pay = new_payment(tenant=2, amount=10_000_000)
    codes = [post(c, "harbor", pay, 1).status_code for _ in range(partner.RATE_LIMIT + 5)]
    assert codes.count(429) >= 4 and codes.count(200) <= partner.RATE_LIMIT
    assert len(ledger(pay)) == codes.count(200)
