"""The Project 07 checker's own logic."""
import sys

import pytest

pytest.importorskip("partner")          # present only on the p07 checkpoints: the checker module needs their settings
sys.path.insert(0, "/checks")
import p07 as chk


def test_only_success_and_decisions_count_as_clean_answers():
    assert chk.only_decisions([200, 409, 409, 422, 404, 403])
    assert not chk.only_decisions([200, 500]) and not chk.only_decisions([200, 401]) and not chk.only_decisions([200, 429])


def test_within_allows_exactly_the_payment():
    assert chk.within(100, 100) and not chk.within(101, 100)


def test_a_repeated_key_needs_every_answer_to_be_one_success_with_one_refund_id():
    assert chk.one_result([200, 200], [7, 7])
    assert not chk.one_result([200, 409], [7, 7]) and not chk.one_result([200, 200], [7, 8])
