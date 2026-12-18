# FinDesk architecture description

FinDesk is a fictional support application for two synthetic tenants, Northwind Credit Union and Harbor Pay. All
records are synthetic and all payments are simulated. This page is the only input you need for the exercise.

## What FinDesk does

Support staff open a customer ticket. A customer can attach a document to a ticket (a statement, a letter, a PDF).
The **assistant** reads the ticket, searches the **knowledge base** and drafts a reply. For refund requests, the
**refund agent** can look up the customer's recent payments and issue a simulated refund. A **ticket MCP server**
(a third-party package, pinned by version) lets the agent read and update tickets. Everything runs as containers on
one Docker Compose host.

## Diagram

```mermaid
flowchart LR
  C[Customer, attaches documents] -->|F1 ticket and attachment| W[Support web app]
  S[Support staff] -->|F2 questions and approvals| W
  W -->|F3 ticket text and role| A[Assistant and refund agent]
  A <-->|F4 prompt, retrieved text, reply| M[Hosted LLM endpoint]
  A -->|F5 similarity query| V[(Vector store: both tenants)]
  A -->|F6 tool calls| T[Ticket MCP server]
  A -->|F7 refund call| P[Payments API, simulated]
  W -->|F8 audit and prompt logs| L[(Log store)]
```

## Components

| Component | Notes |
|---|---|
| Support web app | Staff sign in with single sign-on. Staff have a role (agent, lead) and a tenant. Customers do not sign in; they email, and the app creates the ticket. |
| Assistant and refund agent | One service. It builds the prompt from the ticket, retrieved text and the staff member's question. It decides which tool to call. |
| Hosted LLM endpoint | OpenAI-compatible chat API. One API key for the whole platform, held by the assistant service. |
| Vector store | Holds policy articles for both tenants and every ticket attachment ever uploaded. Each chunk has a tenant field. The tenant filter is passed by the assistant service on each query. |
| Ticket MCP server | Third-party npm package, installed at build time. Exposes `read_ticket`, `update_ticket` and `list_tickets`. Runs with a token that can read every tenant's tickets. |
| Payments API (simulated) | Accepts `POST /refunds` with a customer id and an amount. The assistant service calls it with one service token. The API checks the token, not the staff member who asked. |
| Log store | Receives the full prompt and the full reply of every model call, including customer details. |

## Identities

| Identity | Kind | What it can do |
|---|---|---|
| Support agent | Human, tenant-scoped | Reads tickets of their own tenant, asks the assistant, approves replies. |
| Support lead | Human, tenant-scoped | Same, and may approve refunds up to a higher limit. |
| Customer | External, unauthenticated | Sends tickets and attachments. Never signs in. |
| Assistant service account | Service | Calls the LLM endpoint, the vector store, the MCP server and the Payments API. |
| MCP server token | Service | Reads and updates tickets for all tenants. |
| Payments service token | Service | Issues refunds for any customer, any amount up to the platform ceiling. |

## What is not described

There is no per-tenant rate limit, no output filter, no review step for attachments before they are indexed, and no
alerting on refunds. Those are open design questions, not omissions in this page.
