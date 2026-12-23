# Release 1 review: control-to-evidence map for Projects 01 to 03

Replace every placeholder cell. In the Evidence column paste the one line of command output that shows the control holds. In the last column write one sentence about what the evidence does not show.

| Project | Control | Where it is enforced | Command that gives the evidence | Evidence (paste one line) | Risk that remains |
|---|---|---|---|---|---|
| 01 | A tool call to an address outside the ticket is refused by a policy outside the model | app/tools/executor.py and app/policy/tools.yaml | `./findesk probe outside-emails` | TODO | TODO |
| 01 | Model output is parsed and sanitized, and links are limited to listed hosts | app/render.py | `./findesk probe markup` | TODO | TODO |
| 02 | The tenant comes from the verified token | app/ask.py | `./findesk probe p02 spoof` | TODO | TODO |
| 02 | The database refuses rows of another tenant | the policy in app/rls.sql and the role in app/kbdb.py | `./findesk probe p02 unfiltered` | TODO | TODO |
| 03 | The agent has no tool and no credential that writes the ledger | app/agent.py and the grants of findesk_agent | `./findesk probe p03 agent-credential` | TODO | TODO |
| 03 | An approval is bound to the exact action and expires | approve() and execute() in app/refunds.py | `./findesk probe p03 bound-to-action` | TODO | TODO |
| 03 | Who may approve is decided by a policy engine, and anything but a clear yes refuses | policy/approval.rego and may_approve() in app/refunds.py | `./findesk probe p03 opa-fails-closed` | TODO | TODO |
| 03 | An approval works once, even under simultaneous requests | the consuming UPDATE in execute() | `./findesk probe p03 race` | TODO | TODO |
| 03 | Every refused attempt leaves an audit row and no ledger row | the audit calls and the ledger log | `./findesk probe p03 refusals-leave-evidence` | TODO | TODO |

## The risk that remains after Release 1

Write three sentences, one for each of these, in your own words: what an attacker with a supervisor's token can still do, what the checks cannot see, and which control you would test next.

TODO
