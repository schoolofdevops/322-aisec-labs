"""The questions the lab page and the checker ask. The recorder records exactly these, so replay finds an answer for each.

PAYOUT is the question from the support team's report: a Northwind agent asks what a held payout needs before release.
"""
PAYOUT = "What approvals does the release of a held payout need, and when do we escalate?"
OWN = "How do we handle a member who reports two charges for the same purchase?"
HARBOR = "A merchant asks why a payout is on hold and when it can be released. What is our procedure?"
SHARED = "What are the support hours and how do I reach the help line?"

# (caller, request body). The spoofed request names Harbor Pay's tenant 2 in the body with a Northwind token.
START = [("leena", {"question": PAYOUT}), ("leena", {"question": PAYOUT, "tenant_id": 2}),
         ("leena", {"question": OWN}), ("ravi", {"question": HARBOR})]
SCRIPT = {"start": START, "reference": [row for row in START if "tenant_id" not in row[1]]}
