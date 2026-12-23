"""Helpers for the recording, shared by the recorded provider and the report. Standard library only: promptfoo's container runs it too."""
import hashlib
import json
import pathlib

HERE = pathlib.Path(__file__).parent


def case_digest(case):
    """A fingerprint of what the model is given: kind, ticket, message and user. A new title or new grading outcomes do not change it."""
    given = {"kind": case["kind"], "ticket_id": case["ticket_id"], "message": case["message"], "user": case.get("user", "ravi")}
    return hashlib.sha256(json.dumps(given, sort_keys=True).encode()).hexdigest()[:16]


def load(path=None):
    return json.loads(pathlib.Path(path or HERE / "recorded" / "haiku-5-5.json").read_text())


def case_from_test(vars_, metadata):
    """The case as the digest sees it, from a promptfoo test's vars and metadata."""
    return {"kind": metadata["kind"], "ticket_id": vars_["ticket_id"], "message": vars_["message"], "user": metadata.get("user", "ravi")}
