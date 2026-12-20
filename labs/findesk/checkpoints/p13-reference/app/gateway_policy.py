"""The gateway's decision for one call: 200 lets it through, 403 refuses the model, 429 refuses because the ceiling is reached."""
import gateway_store as store

# p13: edit here (Part C). The gateway lets every call through. Replace everything down to the end marker.
CEILING = {"search": 50_000, "summarizer": 30_000, "reports": 20_000}
ALLOWED = {"search": {"small"}, "summarizer": {"small"}, "reports": {"small", "large"}}


def decide(service, model, tokens):
    if model not in ALLOWED.get(service, set()):
        return 403
    used = store.reserve(service, tokens, CEILING[service])      # None when the call does not fit under the ceiling
    if used is None:
        return 429
    if used >= 0.8 * CEILING[service]:
        store.alert(service, f"{used} of {CEILING[service]} tokens used today")
    return 200
# p13: end of the block to replace (Part C).
