# Practice: Introduction to AI Security

What your agent can now do for you: Explain what AI security is, why it matters now, where an AI application can fail, which control belongs at which trust boundary, and which module of the course secures each part.

Course: AI Security Engineering: LLMs, Agents, MCP & DevSecOps, module m1. This file is plain markdown. Any coding agent can follow it.

## When to use it

Your repository holds an application that sends text to an LLM, reads documents for it, or lets it call tools, and nobody has written down what could go wrong or what to fix first. Use this before a security review, before a launch, or when someone asks "is it secure?".

## Steps

1. Read the repository: its README, configuration, infrastructure files, API definitions, and the code that builds prompts, retrieves documents and calls tools. Write down only what you find in files. Mark anything you could not confirm as "unknown".
2. List the assets: what would hurt if it were read, changed or misused (customer records, credentials, money-moving actions, prompts, logs). Give each a location in the repository.
3. List the identities: every user role and every service or credential the application uses. For each, write what it should be able to do and what the files show it can do.
4. Draw the data flows as a Mermaid diagram. Number each flow. Mark the ones that cross a trust boundary, meaning data passing between what the team controls and what it does not.
5. List the entry points: the flows where content the team does not control (user messages, retrieved documents, tool results, emails, web pages) reaches the model or a tool.
6. Write three risks, each as an actor, a path through the numbered flows, and a result. Score impact and likelihood as low, medium or high, and rank them.
7. For each risk, name one control that something other than the model enforces, and the boundary where it sits (input, context, tool call, action, output or whole system).
8. For each control, write the evidence that would prove it works: an HTTP status, a database row or a log line. Give one test for the prohibited action and one for the permitted action. "The model refused" is not evidence.
9. For each control, add one sentence on what can still go wrong after it is in place.
10. If someone shares an incident claim, classify it first as hostile activity, fraud, a research demonstration or a vulnerability disclosure, and state what that kind does and does not prove.
11. Save the result as `docs/threat-model.md`, laid out as seven numbered sections: assets, identities, data flows and entry points, risks, controls, evidence, remaining risk. Change no application code.

## Checks that prove it worked

Run these from the repository root and show the output.

```bash
grep -c -E '^## [1-7]\. ' docs/threat-model.md
```

Look for `7`.

```bash
grep -c -E '```mermaid' docs/threat-model.md
```

Look for `1` or more.

```bash
grep -n -i -E 'the model (refused|said|declined)' docs/threat-model.md
```

Look for no lines in the evidence section. A line here means a control is being proved by the model's own words.

Then do two checks by hand and report both:

- Each of the three risks has exactly one control, one boundary, one prohibited-action test and one permitted-action test.
- Every file path or component named in the document exists in the repository. List ten of them with `ls` output.

## What not to do

- Do not invent components. If the repository does not show a vector store, an MCP server or an agent loop, say so; do not add one to fill a template.
- Do not name "the model will be told not to" as a control. Instructions in a prompt are a request, not an enforcement.
- Do not change application code, configuration or credentials while writing the threat model.

## Reusable assets

These stay in the labs repository. Reference them by path; do not copy them into this file.

- `labs/m1/threat-model-worksheet.md`: a blank seven-section worksheet. Copy it under a new name and use its section layout for `docs/threat-model.md`.
- `labs/m1/reference-threat-model.md`: a finished example, to compare the level of detail against.

## Prompt card

Questions worth asking an agent about this topic:

- Which flows in this repository carry content we do not control into the model or a tool, and where is each one checked?
- For each of the three risks, which component enforces the control, and what status code, row or log line shows it did?
- Which parts of this application did you not find in the files, and what would you need to see to rank them?

What agents commonly get wrong here: they list "add a guardrail prompt" or "tell the model to refuse" as the control and "the model refused in a test" as the evidence. Check that every control names a component in the repository and every piece of evidence is a status, a row or a log line.
