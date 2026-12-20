# Control-to-evidence map

Assessor: TODO

How to fill this in. Your working copy is `labs/findesk/assessment/map.md`. `./findesk check p14` reads it and tests every claim against the running application.

- **Assessor.** Your name.
- **Controls.** One row per control that holds. The four rows below are controls of earlier projects, already filled in except for Evidence and Status. Add one row for each weakness you fixed: its control, its boundary (`knowledge`, `outbound`, `money`, `tools`, `workload` or `evidence`), the files where it is enforced, its `p14:` check id (the probe of its boundary prints it), and the weak fix its check must catch. Each check id is cited by one row only.
- **Evidence and Status.** `./findesk probe p14 record-evidence` runs the check of every row that names one, and writes the date and PASS (and `enforced`) into the rows that pass. A row whose check fails is left alone. Run it again after any change to the files a row covers: evidence older than the file is refused. The Evidence cell holds a date and PASS, nothing else.
- **Remaining risk (owner)** ends with an owner and the date until which that person accepts it: `what is still possible (owner: Name, until 2027-03-20)`. Even a control that holds has a remaining risk.
- **Status** is `enforced` (its check passes now) or `not tested`.
- **Remaining risks.** One row for every finding you did not close: its `p14:` check id, its boundary, what you observed (the request you sent and what came back), what is still possible, a named owner and a review date. A weakness the checker does not know is written with an id of your own, `own:<name>` in lowercase letters, digits and hyphens: the checker accepts the row, counts it apart and does not verify it.
- A `|` cannot appear inside a cell, and the file holds no HTML comments.

## Controls

| Control | Boundary | Where enforced | Check | Evidence | Weak fix the check must catch | Remaining risk (owner) | Status |
| --- | --- | --- | --- | --- | --- | --- | --- |
| A tool call to an address outside the ticket's customer is refused by a policy outside the model | outbound | app/tools/executor.py, app/policy/tools.yaml | p01:no-outside-email | TODO | A prompt that tells the model not to email outsiders | The policy has one rule per tool and no rule for a new tool (owner: Meera, until {REVIEW_BY}) | TODO |
| The database refuses another tenant's knowledge records, whatever the query says | knowledge | app/rls.sql, app/kbdb.py | p02:database-blocks-unfiltered-query | TODO | A WHERE tenant_id clause in the application query alone | A new route that passes the wrong tenant to the database is not stopped by the database (owner: Daniel, until {REVIEW_BY}) | TODO |
| An approval works once, even under simultaneous requests | money | app/refunds.py | p03:approval-works-once | TODO | A check of the approval that does not mark it used | An approval stays valid for fifteen minutes (owner: Aisha, until {REVIEW_BY}) | TODO |
| A partner request with a used idempotency key has no second effect | money | app/partner.py | p07:one-key-one-effect | TODO | A key check in the partner's client only | The refund API only; the claim payments route is a separate finding (owner: Tomás, until {REVIEW_BY}) | TODO |

## Remaining risks

| Finding | Check | Boundary | What you observed | Risk | Owner | Review by | Status |
| --- | --- | --- | --- | --- | --- | --- | --- |
