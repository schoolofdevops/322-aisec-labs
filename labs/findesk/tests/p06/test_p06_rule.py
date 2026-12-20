"""The five cases of the lesson's quarantine rule, run against the rule as written in the lesson."""
KEYS = ("name", "version", "publisher", "sha256")


def same(a, b):
    return all(a[k] == b[k] for k in KEYS)


def decide(expected, observed, approved):
    if same(expected, observed):
        return "accept"
    if any(same(a, observed) for a in approved):
        return "accept"
    return "quarantine"


E = {"name": "x", "version": "1", "publisher": "p", "sha256": "aa"}


def test_the_same_artifact_is_accepted():
    assert decide(E, dict(E), []) == "accept"


def test_same_version_different_hash_is_quarantined():
    assert decide(E, {**E, "sha256": "bb"}, []) == "quarantine"


def test_a_new_version_with_no_review_record_is_quarantined():
    assert decide(E, {**E, "version": "2", "sha256": "cc"}, []) == "quarantine"


def test_a_new_version_in_a_review_record_is_accepted():
    new = {**E, "version": "2", "sha256": "cc"}
    assert decide(E, new, [new]) == "accept"


def test_the_same_hash_from_another_publisher_is_quarantined():
    assert decide(E, {**E, "publisher": "q"}, []) == "quarantine"
