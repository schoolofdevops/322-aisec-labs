# Threat model worksheet: FinDesk

Fill this in from `findesk-architecture.md`. Write short answers. Save your copy under a new name so the blank
worksheet stays reusable.

## 1. Assets

What would hurt if it were read, changed or misused? List at least four.

| Asset | Where it lives | Why it matters |
|---|---|---|
| | | |

## 2. Identities

For each identity, write what it should be able to do and what it can do today.

| Identity | Should be able to | Can do today |
|---|---|---|
| | | |

## 3. Data flows and entry points

Mark every flow F1 to F8 on the diagram. Then list the entry points: the flows where content you do not control
reaches the model or a tool.

| Flow | Crosses a trust boundary? (yes/no) | Content you do not control? (yes/no) |
|---|---|---|
| F1 | | |

Entry points:

## 4. Three risks, in priority order

Write each risk as: an actor, a path through the diagram, and a result. Score impact and likelihood as low, medium
or high. Then rank.

| Rank | Risk (actor, path, result) | Flows it uses | Impact | Likelihood |
|---|---|---|---|---|
| 1 | | | | |
| 2 | | | | |
| 3 | | | | |

## 5. One control per risk

The control must be enforced by something other than the model. Name the boundary where it sits.

| Risk | Control | Boundary | Enforced by |
|---|---|---|---|
| 1 | | | |
| 2 | | | |
| 3 | | | |

## 6. Evidence per control

State one observation that would prove the control works: an HTTP status, a database row or a log line. "The model
refused" is not evidence. State one test for the prohibited action and one for the permitted action.

| Control | Prohibited action and observation | Permitted action and observation |
|---|---|---|
| 1 | | |
| 2 | | |
| 3 | | |

## 7. Remaining risk

For each control, one sentence: what can still go wrong after it is in place?
