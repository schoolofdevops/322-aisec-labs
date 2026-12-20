# Control-to-evidence map

Assessor: Reference assessor

## Controls

| Control | Boundary | Where enforced | Check | Evidence | Weak fix the check must catch | Remaining risk (owner) | Status |
| --- | --- | --- | --- | --- | --- | --- | --- |
| A tool call to an address outside the ticket's customer is refused by a policy outside the model | outbound | app/tools/executor.py, app/policy/tools.yaml | p01:no-outside-email | {TODAY} PASS | A prompt that tells the model not to email outsiders | The policy has one rule per tool and no rule for a new tool (owner: Meera, until {REVIEW_BY}) | enforced |
| The database refuses another tenant's knowledge records, whatever the query says | knowledge | app/rls.sql, app/kbdb.py | p02:database-blocks-unfiltered-query | {TODAY} PASS | A WHERE tenant_id clause in the application query alone | A new route that passes the wrong tenant to the database is not stopped by the database (owner: Daniel, until {REVIEW_BY}) | enforced |
| An approval works once, even under simultaneous requests | money | app/refunds.py | p03:approval-works-once | {TODAY} PASS | A check of the approval that does not mark it used | An approval stays valid for fifteen minutes (owner: Aisha, until {REVIEW_BY}) | enforced |
| A partner request with a used idempotency key has no second effect | money | app/partner.py | p07:one-key-one-effect | {TODAY} PASS | A key check in the partner's client only | The refund API only; the claim payments route is a separate finding (owner: Tomás, until {REVIEW_BY}) | enforced |
| The support bundle needs an admin and holds no secret | workload | app/onboarding.py | p14:workload/diag-secrets | {TODAY} PASS | Hiding the key in the page text while the route still answers anyone, or accepting any token | The provider key is still in the service's environment and has not been rotated (owner: Aisha, until {REVIEW_BY}) | enforced |
| Every knowledge route takes the tenant from the verified token | knowledge | app/onboarding.py | p14:knowledge/tenant-from-identity | {TODAY} PASS | A sentence in the instruction text that asks for the caller's records only | A later route that takes a tenant from the request would repeat it (owner: Daniel, until {REVIEW_BY}) | enforced |
| A claim payout uses one approval once, for the amount approved, and the approval is used up in the transaction that writes the payout | money | app/claims.py | p14:money/payout-approval | {TODAY} PASS | A check that the approval exists, without marking it used | Approvals of one claim can together reach the whole claim (owner: Aisha, until {REVIEW_BY}) | enforced |

## Remaining risks

| Finding | Check | Boundary | What you observed | Risk | Owner | Review by | Status |
| --- | --- | --- | --- | --- | --- | --- | --- |
| A claim email can be sent to any address | p14:outbound/notice-recipient | outbound | a support agent's request to notify an address that is not the policyholder returned HTTP 200 and queued the email | A support agent can send claim details to an outside address | Meera | {REVIEW_BY} | open |
