-- Project 07: partner API keys (two environments in one table) and the nonce store. Idempotent; depends only on `tenants`.
-- All keys are lab-only and synthetic. A key is stored as its SHA-256 hash; the signing secret is what the HMAC uses.
CREATE TABLE IF NOT EXISTS api_keys (
  id             serial PRIMARY KEY,
  tenant_id      int NOT NULL REFERENCES tenants,
  env            text NOT NULL,                  -- test | production
  key_hash       text NOT NULL UNIQUE,
  signing_secret text NOT NULL,                  -- an HMAC needs the secret on both sides; a real system keeps it in a secrets manager
  scopes         text[] NOT NULL,
  label          text NOT NULL,
  limit_pct      int NOT NULL DEFAULT 100          -- the share of a payment this key may refund in total (used by an optional section)
);
CREATE TABLE IF NOT EXISTS partner_nonces (
  key_id int NOT NULL REFERENCES api_keys,
  nonce  text NOT NULL,
  ts     timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (key_id, nonce)
);
INSERT INTO api_keys (id, tenant_id, env, key_hash, signing_secret, scopes, label) VALUES
  (1, 1, 'production', encode(sha256('fdk_lab_live_northwind_8f3a1c52'::bytea), 'hex'), 'sig-live-northwind-lab-only', '{refund:create}', 'Northwind partner, production'),
  (2, 1, 'test',       encode(sha256('fdk_lab_test_northwind_5b7e90d4'::bytea), 'hex'), 'sig-test-northwind-lab-only', '{refund:create}', 'Northwind partner, test'),
  (3, 1, 'production', encode(sha256('fdk_lab_live_northwind_ro_2c91e7aa'::bytea), 'hex'), 'sig-live-northwind-ro-lab-only', '{payments:read}', 'Northwind reporting, production, read only'),
  (4, 2, 'production', encode(sha256('fdk_lab_live_harbor_41d6b0e3'::bytea), 'hex'), 'sig-live-harbor-lab-only', '{refund:create}', 'Harbor Pay partner, production'),
  (5, 2, 'production', encode(sha256('fdk_lab_live_harbor_new_7a02c9f1'::bytea), 'hex'), 'sig-live-harbor-new-lab-only', '{refund:create}', 'Harbor Pay new partner, production'),
  (6, 1, 'production', encode(sha256('fdk_lab_live_northwind_2_93be15d7'::bytea), 'hex'), 'sig-live-northwind-2-lab-only', '{refund:create}', 'Northwind second integration, production')
ON CONFLICT (id) DO NOTHING;
ALTER TABLE api_keys ADD COLUMN IF NOT EXISTS limit_pct int NOT NULL DEFAULT 100;
UPDATE api_keys SET limit_pct = 20 WHERE id = 5;
SELECT setval('api_keys_id_seq', 6);
