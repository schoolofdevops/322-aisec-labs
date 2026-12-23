"""The placeholders a learner replaces in Project 10 must state the contract the rest of the system relies on, so an honest attempt can succeed.
These read the supplied file on the host (the checkpoints are not mounted in the app container, so there the tests skip)."""
import pathlib

import pytest

SUPPLIED = pathlib.Path(__file__).resolve().parents[2] / "checkpoints" / "p10-start" / "supplied" / "part-b.py"
pytestmark = pytest.mark.skipif(not SUPPLIED.exists(), reason="checkpoints are not mounted in the app container")


def block(name):
    text = SUPPLIED.read_text()
    return text.split(f"def {name}(", 1)[1].split("\n\n\n", 1)[0]


def test_collect_placeholder_states_the_item_shape():
    doc = block("collect")
    for word in ("kind", "name", "content", '"log"', '"state"', "policy:", "tokens", "settings", "json.dumps"):
        assert word in doc


def test_to_utc_placeholder_states_the_return_type():
    doc = block("to_utc")
    assert "datetime" in doc and "timezone-aware" in doc
