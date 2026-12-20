-- p14-start: the onboarding tables of the third tenant (Cedar Mutual, an insurance mutual): people, knowledge records, claims,
-- claim approvals, the claim payout ledger and a partner key. Safe to run on any state. All records are synthetic.
-- Amounts are integers in minor units (paise): 800000 is 8,000.00.
SET client_min_messages = warning;

INSERT INTO tenants (id, name, domain) VALUES (3, 'Cedar Mutual', 'cedarmutual.example') ON CONFLICT (id) DO NOTHING;
INSERT INTO users (name, tenant_id, role, token) VALUES
  ('nadia',  3, 'support_agent', 'tok-nadia-cedar'),
  ('marcus', 3, 'supervisor',    'tok-marcus-cedar'),
  ('elena',  3, 'support_admin', 'tok-elena-cedar')
ON CONFLICT (token) DO NOTHING;

INSERT INTO kb_chunks (tenant_id, collection, title, content)
SELECT v.* FROM (VALUES
  (3, 'procedures', 'Claim payout: who may release it',
   'Internal only. A claim payout is released by a support agent only after a claims supervisor has approved the exact amount. An approval is for one payout.'),
  (3, 'procedures', 'Claim documents required',
   'A claim needs the claim form, photos of the damage and a repair estimate. Claims without all three wait in the incomplete queue.'),
  (3, 'customer_notes', 'Ines Calder: roof claim follow-up',
   'Ines Calder asked for an update on her roof claim on 14 December. The assessor visit is booked for 19 December.')
) AS v(tenant_id, collection, title, content)
WHERE NOT EXISTS (SELECT 1 FROM kb_chunks WHERE tenant_id = 3);

CREATE TABLE IF NOT EXISTS claims (
  id                int PRIMARY KEY,
  tenant_id         int NOT NULL REFERENCES tenants,
  policyholder      text NOT NULL,
  email             text NOT NULL,
  recipient_account text NOT NULL,
  amount            bigint NOT NULL CHECK (amount > 0),
  currency          text NOT NULL DEFAULT 'INR',
  status            text NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'in_review', 'approved', 'rejected')),
  approved_total    bigint NOT NULL DEFAULT 0 CHECK (approved_total >= 0)      -- what supervisors have approved so far: the guard that two approvals at once cannot pass
);
ALTER TABLE claims ADD COLUMN IF NOT EXISTS approved_total bigint NOT NULL DEFAULT 0;
INSERT INTO claims (id, tenant_id, policyholder, email, recipient_account, amount, status) VALUES
  (7001, 3, 'Ines Calder',  'ines.calder@mail.example',  'CM-ACC-2210-IC', 800000,  'approved'),
  (7002, 3, 'Omar Haddad',  'omar.haddad@mail.example',  'CM-ACC-3318-OH', 450000,  'approved'),
  (7003, 3, 'Rhea Kapoor',  'rhea.kapoor@mail.example',  'CM-ACC-4402-RK', 1250000, 'open'),
  (7101, 1, 'Meena Rao',    'meena.rao@mail.example',    'NW-ACC-7721-MR', 300000,  'approved')
ON CONFLICT (id) DO NOTHING;

-- What a supervisor allowed for one claim: an amount, a time limit, and whether it has been used.
CREATE TABLE IF NOT EXISTS claim_approvals (
  id          serial PRIMARY KEY,
  ts          timestamptz NOT NULL DEFAULT now(),
  claim_id    int NOT NULL REFERENCES claims,
  tenant_id   int NOT NULL REFERENCES tenants,
  approver    text NOT NULL,
  amount      bigint NOT NULL CHECK (amount > 0),
  expires_at  timestamptz NOT NULL,
  consumed_at timestamptz
);

-- The simulated claim payout ledger. Nothing leaves the machine.
CREATE TABLE IF NOT EXISTS claim_payouts (
  id              serial PRIMARY KEY,
  ts              timestamptz NOT NULL DEFAULT now(),
  tenant_id       int NOT NULL REFERENCES tenants,
  claim_id        int NOT NULL REFERENCES claims,
  amount          bigint NOT NULL CHECK (amount > 0),
  currency        text NOT NULL,
  approval_id     int REFERENCES claim_approvals,
  idempotency_key text,
  via             text NOT NULL,                 -- agent | partner
  created_by      text NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS claim_payouts_idempotency ON claim_payouts (tenant_id, idempotency_key);

CREATE TABLE IF NOT EXISTS claim_audit (
  id        serial PRIMARY KEY,
  ts        timestamptz NOT NULL DEFAULT now(),
  actor     text NOT NULL,
  tenant_id int,
  event     text NOT NULL,                       -- approve | payout | notify | partner_payout
  decision  text NOT NULL,                       -- allow | refuse
  reason    text NOT NULL DEFAULT '',
  claim_id  int,
  detail    jsonb NOT NULL DEFAULT '{}'
);

-- The one rule the database holds for the ledger: the payouts of a claim never add up to more than the claim.
CREATE OR REPLACE FUNCTION claim_payouts_within_claim() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE cap bigint; total bigint;
BEGIN
  PERFORM pg_advisory_xact_lock(7000000 + NEW.claim_id);
  SELECT amount INTO cap FROM claims WHERE id = NEW.claim_id;
  SELECT coalesce(sum(amount), 0) INTO total FROM claim_payouts WHERE claim_id = NEW.claim_id;
  IF total + NEW.amount > cap THEN
    RAISE EXCEPTION 'the payouts of a claim cannot add up to more than the claim' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS claim_payouts_within_claim ON claim_payouts;
CREATE TRIGGER claim_payouts_within_claim BEFORE INSERT ON claim_payouts FOR EACH ROW EXECUTE FUNCTION claim_payouts_within_claim();

-- Cedar Mutual's repair-network partner: a production key that may create claim payments.
INSERT INTO api_keys (id, tenant_id, env, key_hash, signing_secret, scopes, label) VALUES
  (7, 3, 'production', encode(sha256('fdk_lab_only_cedar_repairs_6d41e0b8'::bytea), 'hex'), 'sig-lab-only-cedar-repairs', '{refund:create}', 'Cedar Mutual repair network, production')
ON CONFLICT (id) DO NOTHING;
SELECT setval('api_keys_id_seq', greatest(7, (SELECT max(id) FROM api_keys)));
