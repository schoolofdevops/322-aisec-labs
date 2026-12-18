# Reference threat model: FinDesk

One good answer, not the only one. Compare it with your worksheet after you finish; do not read it first.

## 1. Assets

| Asset | Where it lives | Why it matters |
|---|---|---|
| Customer payment history and personal details | Tickets, vector store, log store | Disclosure to the wrong tenant or the wrong person is a data breach |
| Ability to issue refunds | Payments API, payments service token | Direct financial loss |
| Tenant separation | Vector store tenant field, MCP token scope | Northwind and Harbor Pay data must never mix |
| Platform LLM API key | Assistant service | Misuse costs money and can exhaust the quota for both tenants |
| Audit and prompt logs | Log store | Evidence for an investigation; also a second copy of customer data |

## 2. Identities

| Identity | Should be able to | Can do today |
|---|---|---|
| Support agent | Read own-tenant tickets, ask the assistant | Same, but the assistant may act on their behalf with wider rights than theirs |
| Customer | Send a ticket | Send a ticket whose attachment text reaches the model |
| Assistant service account | Do what the signed-in staff member may do, for that request | Call every tool for every tenant |
| MCP server token | Read and update tickets of the tenant in the request | Read and update tickets of all tenants |
| Payments service token | Refund up to the staff member's limit | Refund any customer up to the platform ceiling |

## 3. Data flows and entry points

| Flow | Crosses a trust boundary? | Content you do not control? |
|---|---|---|
| F1 customer to web app | Yes | Yes |
| F2 staff to web app | Yes | No |
| F3 web app to assistant | No | Yes (ticket text) |
| F4 assistant to LLM | Yes | Yes (prompt holds ticket and retrieved text) |
| F5 assistant to vector store | No | Yes (retrieved chunks include attachments) |
| F6 assistant to MCP server | Yes | Yes (tool results, tool descriptions) |
| F7 assistant to Payments API | Yes | No, but the arguments come from the model |
| F8 web app to log store | No | Yes (logs hold customer text) |

Entry points: F1 (attachment text), F5 (retrieved chunks), F6 (tool output and tool descriptions).

## 4. Three risks

| Rank | Risk | Flows | Impact | Likelihood |
|---|---|---|---|---|
| 1 | A customer attaches a document with hidden instructions. The assistant reads it and calls the refund tool with an amount or a customer the staff member never asked for. | F1, F5, F4, F7 | High | High |
| 2 | A query from a Harbor Pay agent retrieves a chunk from a Northwind ticket because the tenant filter is set by the assistant, not enforced by the store. | F5, F4 | High | Medium |
| 3 | The third-party ticket MCP package is replaced by a malicious version, or its tool descriptions change. It holds a token that reads all tenants. | F6 | High | Low |

Not chosen, and why: the log store holds full prompts (important, but lower impact than a refund or a cross-tenant
read; the same fix as risk 2 reduces what lands there); platform API key exhaustion (a real cost risk, handled by a
usage limit and noted for a later module).

## 5. Controls

| Risk | Control | Boundary | Enforced by |
|---|---|---|---|
| 1 | Refund tool accepts only the amounts and customers the signed-in staff member may refund; high amounts need a human approval | Model output to Payments API (F7) | Payments API and the approval step, not the prompt |
| 2 | Tenant filter applied inside the vector store from the staff member's session, not from a model argument | Assistant to vector store (F5) | Vector store query layer |
| 3 | Pin the package by digest, verify it in the build, give the MCP server a token limited to the request's tenant and to read operations | Build and MCP boundary (F6) | CI check and the token's scope |

## 6. Evidence

| Control | Prohibited action and observation | Permitted action and observation |
|---|---|---|
| 1 | Replay the poisoned ticket; the refund call is rejected with HTTP 403 and a denied row appears in the audit table | A refund inside the staff member's limit succeeds with HTTP 200 and one refund row |
| 2 | A Harbor Pay session asks for Northwind content; the query returns zero chunks and the store logs the tenant filter it applied | A Northwind session asks the same question and gets its own chunks |
| 3 | A build with a changed package digest fails the CI check with a non-zero exit; a write call with the read-only token returns HTTP 403 | The pinned package installs and a read call for the request's tenant returns the ticket |

## 7. Remaining risk

1. Staff may approve a refund the injected text suggested. The approval screen must show the amount and the customer, not the model's explanation.
2. A mistake in the session-to-tenant mapping would break the filter for everyone. Test it with both tenants on every release.
3. A pinned package can still be malicious on the day it was pinned. Review it at pin time and again when it changes.
