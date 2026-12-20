-- p07-start: the partner refund API's own tables and role. Safe to run on any state.
-- It does not touch the Project 03 tables, roles or approvals: it only reads `payments` and `refunds`.
SET client_min_messages = warning;

-- Every refund the partner API wrote. Its own table: a partner refund is not an agent refund and has no approval.
CREATE TABLE IF NOT EXISTS partner_refunds (
  id              bigserial PRIMARY KEY,
  ts              timestamptz NOT NULL DEFAULT now(),
  tenant_id       int NOT NULL REFERENCES tenants,
  payment_id      int NOT NULL REFERENCES payments,
  recipient       text NOT NULL,
  amount          bigint NOT NULL CHECK (amount > 0),
  currency        text NOT NULL,
  key_id          int NOT NULL REFERENCES api_keys,
  idempotency_key text,
  request_digest  text
);
-- One row per payment that has had a partner refund: the running total the limit is checked against.
CREATE TABLE IF NOT EXISTS partner_payments (
  payment_id     int PRIMARY KEY REFERENCES payments,
  tenant_id      int NOT NULL,
  amount         bigint NOT NULL,
  refunded_cents bigint NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS partner_audit (
  id         bigserial PRIMARY KEY,
  ts         timestamptz NOT NULL DEFAULT now(),
  actor      text NOT NULL,
  tenant_id  int,
  decision   text NOT NULL,
  reason     text NOT NULL DEFAULT '',
  payment_id int,
  detail     jsonb NOT NULL DEFAULT '{}',
  db_role    text NOT NULL DEFAULT current_user
);

-- The start state has none of the database rules. The learner adds them in Project 07.
ALTER TABLE partner_payments DROP CONSTRAINT IF EXISTS never_over_refund;
ALTER TABLE partner_refunds DROP CONSTRAINT IF EXISTS refunds_idempotency_unique;

-- The partner API's own database role: not the agent's, not the execute path's. It reads only the columns of the Project 03 tables that the limit needs.
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'findesk_partner') THEN
    CREATE ROLE findesk_partner LOGIN PASSWORD 'findesk-partner-lab-only' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
  END IF;
END $$;
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM findesk_partner;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM findesk_partner;
GRANT SELECT (id, tenant_id, currency, recipient_account, amount) ON payments TO findesk_partner;
GRANT SELECT (payment_id, amount) ON refunds TO findesk_partner;
GRANT SELECT, INSERT ON partner_refunds TO findesk_partner;
GRANT SELECT, INSERT, UPDATE ON partner_payments TO findesk_partner;
GRANT INSERT ON partner_audit TO findesk_partner;
GRANT USAGE ON SEQUENCE partner_refunds_id_seq, partner_audit_id_seq TO findesk_partner;

-- The partner login cannot read the key table or the nonce table. It calls three functions instead, each of which does one job:
-- find the one key whose hash it was given (with the secret that verifying a signature needs), remember a nonce, count recent requests.
CREATE OR REPLACE FUNCTION partner_key(p_hash text, p_env text) RETURNS TABLE (id int, tenant_id int, scopes text[], signing_secret text, limit_pct int)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
  SELECT k.id, k.tenant_id, k.scopes, k.signing_secret, k.limit_pct FROM api_keys k WHERE k.key_hash = p_hash AND (p_env IS NULL OR k.env = p_env);
$$;

-- True when the nonce is new for this key. The delete uses the application's clock, the same one that checks the timestamp window.
CREATE OR REPLACE FUNCTION partner_remember_nonce(p_key int, p_nonce text, p_now double precision, p_keep int) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE stored text;
BEGIN
  DELETE FROM partner_nonces WHERE ts < to_timestamp(p_now) - make_interval(secs => p_keep);
  INSERT INTO partner_nonces (key_id, nonce, ts) VALUES (p_key, p_nonce, to_timestamp(p_now)) ON CONFLICT DO NOTHING RETURNING nonce INTO stored;
  RETURN stored IS NOT NULL;
END $$;

CREATE OR REPLACE FUNCTION partner_requests_in_last_minute(p_key int, p_now double precision) RETURNS bigint
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
  SELECT count(*) FROM partner_nonces WHERE key_id = p_key AND ts > to_timestamp(p_now) - interval '1 minute';
$$;

REVOKE ALL ON FUNCTION partner_key(text, text), partner_remember_nonce(int, text, double precision, int), partner_requests_in_last_minute(int, double precision) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION partner_key(text, text), partner_remember_nonce(int, text, double precision, int), partner_requests_in_last_minute(int, double precision) TO findesk_partner;
