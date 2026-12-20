"""findesk-textutils: small text helpers for FinDesk (a lab-only package; the name is not on any real index)."""

__version__ = "1.0.0"


def normalize(text):
    """Collapse runs of whitespace and trim the ends."""
    return " ".join(text.split())
