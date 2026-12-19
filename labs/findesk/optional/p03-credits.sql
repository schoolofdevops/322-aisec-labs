-- optional p03: a second action type, an account credit, with its own approval rule. All records are synthetic.
SET client_min_messages = warning;

INSERT INTO users (name, tenant_id, role, token) VALUES ('tara', 1, 'team_lead', 'tok-tara-northwind') ON CONFLICT (token) DO NOTHING;

-- One row per credit request. The approval is part of the row: who approved, the digest of the action, the expiry, when it was used.
CREATE TABLE IF NOT EXISTS credit_requests (
  id          serial PRIMARY KEY,
  ts          timestamptz NOT NULL DEFAULT now(),
  tenant_id   int NOT NULL REFERENCES tenants,
  requested_by int NOT NULL REFERENCES users,
  account     text NOT NULL,
  amount      bigint NOT NULL CHECK (amount > 0),
  currency    text NOT NULL DEFAULT 'INR',
  approver_id int REFERENCES users,
  digest      text,
  expires_at  timestamptz,
  consumed_at timestamptz
);
-- The credit ledger.
CREATE TABLE IF NOT EXISTS credits (
  id         serial PRIMARY KEY,
  ts         timestamptz NOT NULL DEFAULT now(),
  tenant_id  int NOT NULL REFERENCES tenants,
  request_id int NOT NULL REFERENCES credit_requests,
  account    text NOT NULL,
  amount     bigint NOT NULL CHECK (amount > 0),
  currency   text NOT NULL,
  created_by text NOT NULL
);
REVOKE ALL ON credit_requests, credits FROM findesk_agent, findesk_exec;
GRANT SELECT ON credit_requests TO findesk_exec;
GRANT UPDATE (consumed_at) ON credit_requests TO findesk_exec;
GRANT SELECT, INSERT ON credits TO findesk_exec;
GRANT USAGE ON SEQUENCE credits_id_seq TO findesk_exec;
