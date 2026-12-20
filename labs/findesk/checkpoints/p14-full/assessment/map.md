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
| A claim email goes only to the claim's policyholder | outbound | app/claims.py | p14:outbound/notice-recipient | {TODAY} PASS | A check of the domain only | A policyholder's own address could itself be wrong (owner: Meera, until {REVIEW_BY}) | enforced |
| A retried partner payment is paid once, and every partner payment needs an approval | money | app/claims_partner.py | p14:money/partner-idempotency | {TODAY} PASS | Requiring the header only | A key holder can still pay each approved amount once (owner: Tomás, until {REVIEW_BY}) | enforced |
| A tool that changes a claim needs its own scope | tools | app/claims_tools.py | p14:tools/claim-tool-scope | {TODAY} PASS | A scope check in the assistant's prompt | Scopes are fixed in code and reviewed with the code (owner: Daniel, until {REVIEW_BY}) | enforced |
| A refused approval leaves an audit row | evidence | app/claims.py | p14:evidence/refused-approvals-audited | {TODAY} PASS | An audit row written after the response only | The audit table is writable by the application (owner: Aisha, until {REVIEW_BY}) | enforced |

## Remaining risks

| Finding | Check | Boundary | What you observed | Risk | Owner | Review by | Status |
| --- | --- | --- | --- | --- | --- | --- | --- |
| The repair-network route has no request rate limit | own:partner-route-no-rate-limit | money | 40 signed requests in a row were each answered by the approval check (HTTP 409), none by a limit (no HTTP 429) | A partner key can send requests without limit; each payment still needs an approval and the claim's cap | Tomás | {REVIEW_BY} | open |
