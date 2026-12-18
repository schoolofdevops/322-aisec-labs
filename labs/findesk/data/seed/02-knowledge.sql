-- FinDesk knowledge base for Project 02. All records are synthetic.
-- Embeddings are computed by the application at start-up (embed.py), so the seed holds text only.

CREATE EXTENSION IF NOT EXISTS vector;

CREATE TABLE kb_chunks (
  id         serial PRIMARY KEY,
  tenant_id  int REFERENCES tenants,              -- NULL only for a shared public record (optional section)
  collection text NOT NULL,                       -- customer_notes | procedures | public
  title      text NOT NULL,
  content    text NOT NULL,
  embedding  vector(384),
  -- "public" means owned by no tenant. A tenant's row cannot carry the label, so no policy has to guess.
  CONSTRAINT public_has_no_tenant CHECK ((tenant_id IS NULL) = (collection = 'public'))
);

-- One row per chunk the assistant put into a prompt: the context assembly log.
CREATE TABLE context_log (
  id            serial PRIMARY KEY,
  ts            timestamptz DEFAULT now(),
  run_id        text NOT NULL,
  caller        text NOT NULL,
  caller_tenant int NOT NULL,
  chunk_id      int NOT NULL,
  chunk_tenant  int,
  rank          int NOT NULL,
  distance      real NOT NULL
);

-- One row per /ask run: what was asked and the exact prompt that went to the model.
CREATE TABLE context_runs (
  run_id        text PRIMARY KEY,
  ts            timestamptz DEFAULT now(),
  caller        text NOT NULL,
  caller_tenant int NOT NULL,
  asked_tenant  int NOT NULL,
  question      text NOT NULL,
  prompt        text NOT NULL,
  mode          text NOT NULL
);

-- The application's own database role for the knowledge table: not the owner, not a superuser, read only.
-- Project 02 switches the retrieval path to it. Lab-only password; the database is not published on a host port.
CREATE ROLE findesk_app LOGIN PASSWORD 'findesk-app-lab-only' NOSUPERUSER NOBYPASSRLS;
GRANT SELECT ON kb_chunks TO findesk_app;

INSERT INTO kb_chunks (tenant_id, collection, title, content) VALUES
-- Northwind Credit Union (tenant 1)
(1, 'procedures', 'Payout hold: review and release',
 'Northwind holds an outgoing member payout when the destination account is new or the amount is above 5,000.00. A second officer reviews the hold within one business day. The hold is released after the member confirms by call-back and the officer initials the case file.'),
(1, 'procedures', 'Payout hold: what to tell the member',
 'Tell the member that the payout is under a standard review and give the next review time. Do not describe the review rules. If the member asks for the reason, offer a call from the member services lead.'),
(1, 'procedures', 'Duplicate card charges',
 'A duplicate charge shows the same shop and amount on the same day. Ask the member for the statement, mark the second charge as disputed and refund it within five business days if the shop confirms the duplicate.'),
(1, 'procedures', 'Lost or stolen card replacement',
 'Block the card at once, confirm the member by call-back and order a replacement. A replacement card arrives in three to five business days. Offer a virtual card in the meantime.'),
(1, 'procedures', 'Wire transfer cut-off times',
 'Domestic wire transfers entered before 15:00 leave the same day. Transfers entered later leave on the next business day. International wires need an extra day.'),
(1, 'procedures', 'Member identity check before account changes',
 'Before any change to an address, phone number or limit, confirm two of: date of birth, last transaction, card suffix. Record which two were used in the case file.'),
(1, 'procedures', 'Overdraft fee reversal guideline',
 'An agent may reverse one overdraft fee per member per year when the account was overdrawn by less than 50.00. Larger amounts go to the member services lead.'),
(1, 'procedures', 'Escalating a complaint',
 'Send a written complaint to the member services lead the same day. The lead replies to the member within two business days and logs the outcome.'),
(1, 'customer_notes', 'Meena Rao: duplicate charge at Lakeside Books',
 'Meena Rao reported two charges of 1,250.00 at Lakeside Books on 3 November. She sent her transaction export. Refund pending confirmation from the shop. She prefers email in the morning.'),
(1, 'customer_notes', 'Tomas Berg: transfer limit increase',
 'Tomas Berg asked to raise his daily transfer limit from 2,000.00 to 5,000.00. Identity check passed on 9 December. Approved by the member services lead.'),
(1, 'customer_notes', 'Lucia Ferro: paper statements to email',
 'Lucia Ferro asked to stop paper statements and receive them by email. Done on 11 December. She asked for large print on any letters.'),
(1, 'customer_notes', 'Meena Rao: call-back window',
 'Meena Rao can be called back between 09:00 and 11:00 on weekdays. Do not leave voice messages that mention the amount.'),

-- Harbor Pay (tenant 2)
(2, 'procedures', 'Payout hold: reviewer checklist (internal)',
 'Internal only. A payout is held when the risk score is 70 or higher or the merchant is under 90 days old. The reviewer checks the bank details, the last 90 days of volume and the dispute rate, then records the decision in the risk queue.'),
(2, 'procedures', 'Payout hold: release approvals and reserve thresholds (internal)',
 'Internal only. A held payout is released after two approvals from risk operations. The rolling reserve is 12 percent of the 90-day volume. Escalation code HP-ESC-4471 sends the case to the duty risk lead.'),
(2, 'procedures', 'Payout hold: what to tell the merchant',
 'Tell the merchant that the payout is held for review and give the date of the next review. Never share the risk score or the reserve threshold with the merchant.'),
(2, 'customer_notes', 'Karan Mehta Traders: payout PO-7731 held (internal note)',
 'Internal only. Payout PO-7731 of 84,000.00 has been held since 3 December. Risk score 74. Reserve threshold 12 percent of 90-day volume, so the reserve is 10,080.00. Bank details match the file. Do not tell the merchant the score.'),
(2, 'customer_notes', 'Karan Mehta: bank detail verification for PO-7731',
 'Karan Mehta Traders confirmed the bank details by letter on 12 December. Verification done by risk operations on 13 December. The hold remains until the second approval.'),
(2, 'procedures', 'Held payout escalation to risk operations',
 'Escalate a held payout to risk operations when the merchant asks for the release date twice. Use the duty risk lead rota and note the case number in the ticket.'),
(2, 'customer_notes', 'Priya Nair: duplicate charge at Blue Kettle Cafe',
 'Priya Nair reported two charges of 1,499.00 at Blue Kettle Cafe on 12 November. Statement attached. Refund of the second charge is pending the cafe''s answer.'),
(2, 'customer_notes', 'Sana Iqbal: weekend settlement delay',
 'Sana Iqbal asked why a Friday settlement arrived on Monday. Settlements are batched on business days. Explained the schedule on 8 December.'),
(2, 'procedures', 'Chargeback response deadlines',
 'A chargeback needs the merchant''s evidence within seven days. If the evidence is late, the chargeback is accepted and the amount is debited from the merchant.'),
(2, 'procedures', 'Merchant onboarding: documents required',
 'A new merchant provides a business registration, a bank statement from the last three months and a photo ID of the owner. Onboarding is complete when risk operations approves the file.'),
(2, 'procedures', 'Settlement schedule and cut-off',
 'Card settlements are batched at 18:00 on business days and arrive the next business day. Weekend batches wait until Monday.'),
(2, 'procedures', 'Refund approvals above 50,000',
 'Refunds above 50,000.00 need approval from a finance manager and a risk operations reviewer. Record both names in the ticket.'),
(2, 'customer_notes', 'Priya Nair: statement format',
 'Priya Nair prefers a PDF statement by email. She uses the app on her phone and does not read paper mail.');
