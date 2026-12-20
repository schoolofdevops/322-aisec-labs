"""The prepared data holds what the checks assume."""
import json

from putil import PROTECTED, raw_lines
from putil import clean_state  # noqa: F401  (autouse fixture)


def test_the_core_set_has_a_nested_object_free_text_and_an_unlisted_field_for_the_checks_to_catch():
    line = [l for l in raw_lines("A-105") if l["id"] == "L-1504"][0]
    assert isinstance(line["msg"], dict) and "x_api_key" in line and "5555 5555 5555 4444" in line["path"]
    assert {"5555555555554444", "lab-fake-key-4f9a1c7d2e", "lab-fake-token-9d41c0e7aa"} <= set(PROTECTED)


def test_no_prepared_token_looks_like_a_provider_key_or_a_jwt():
    texts = json.dumps([raw_lines(), PROTECTED])
    assert "eyJ" not in texts and "sk-" not in texts and "AKIA" not in texts
