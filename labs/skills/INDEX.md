# AI Security Engineering: LLMs, Agents, MCP & DevSecOps: apply the course to this repository

Pick the practice that matches the work in front of you. Each one is a playbook an agent can follow.

- [Introduction to AI Security](introduction-to-ai-security/PLAYBOOK.md): Explain what AI security is, why it matters now, where an AI application can fail, which control belongs at which trust boundary, and which module of the course secures each part.
- [Prompt Injection Defense for an LLM Assistant](p01-prompt-injection-defense/PLAYBOOK.md): Keep an LLM assistant from taking an action the user is not allowed to take, even after it reads a poisoned document, while normal tasks keep working.
- [Data Leakage Prevention in a RAG Assistant](p02-rag-data-leakage-prevention/PLAYBOOK.md): Make a RAG assistant return only the records of the caller's own tenant, decided before the model sees any text.
- [Agent Permissions and Action Authorization](p03-agent-permissions-and-action-authorization/PLAYBOOK.md): Limit an agent to proposing a consequential action, so that the action runs once and only as the exact action a person approved.
- [MCP Integration Security](p04-mcp-integration-security/PLAYBOOK.md): Make an MCP integration accept only tokens issued for it, with scoped access, and run a local MCP process under its own restrictions.
- [AI Coding Assistant and Repository Access Security](p05-ai-coding-assistant-and-repository-security/PLAYBOOK.md): Give an AI coding assistant a scoped workflow in a repository: it cannot read the secrets, and its writes land only through review.
- [AI Component and Dependency Verification](p06-ai-supply-chain-verification/PLAYBOOK.md): Build a component inventory for an AI application, verify the origin of its artifacts, and hold back a dependency that changed unexpectedly.
- [Financial API Hardening Against Automated Abuse](p07-financial-api-hardening/PLAYBOOK.md): Make an API enforce its own business rules, refuse replayed requests, and use separate credentials per environment.
- [Repeatable AI Security Evaluations](p08-repeatable-ai-security-evaluations/PLAYBOOK.md): Build a repeatable AI security evaluation suite: policy assertions that must always pass, and adversarial and normal-use runs reported as rates.
- [Security Alert Triage with a Constrained AI Assistant](p09-alert-triage-with-a-constrained-ai-assistant/PLAYBOOK.md): Run alert triage with an AI assistant whose summaries cite their evidence, which never sees protected fields, and which does not follow instructions written into a log.
- [Incident Investigation and Containment](p10-incident-investigation-and-containment/PLAYBOOK.md): Take an incident from first alert to a verified timeline, reviewed containment and recovery evidence.
- [AI Security Checks in CI/CD](p11-ai-security-checks-in-ci-cd/PLAYBOOK.md): Make a delivery pipeline refuse a release that fails its secret, code, dependency, container or AI-policy checks.
- [Runtime Hardening on Docker and Kubernetes](p12-runtime-hardening/PLAYBOOK.md): Run an AI application with minimized privileges, one identity per workload, and network rules that have been tested.
- [Model API Misuse Detection and Usage Limits](p13-model-api-misuse-detection-and-usage-limits/PLAYBOOK.md): Limit model API credentials, alert on unusual usage, and stop runaway consumption with a tested cut-off.
- [Financial-Services AI Security Assessment](p14-financial-services-security-assessment/PLAYBOOK.md): Assess a whole AI application on a new challenge and hand over a control-to-evidence map with the remaining risks stated.

## How to use the bundle

1. Copy the `skills/` folder into the repository: `cp -R skills/. <your-repo>/skills/`
2. Append `skills/AGENTS.fragment.md` to the repository's `AGENTS.md`.
3. Give your agent one practice to apply, for example: "Apply skills/introduction-to-ai-security/PLAYBOOK.md to this repository and show the checks."

Course site: https://schoolofdevops.github.io/322-aisec-site/
