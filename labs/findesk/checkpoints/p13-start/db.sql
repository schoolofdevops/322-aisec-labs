-- p13-start: the gateway's tables and the two database logins that touch them. Safe to run on any state.
SET client_min_messages = warning;

-- One row per credential a service uses to call the gateway. Only a hash is stored.
CREATE TABLE IF NOT EXISTS service_credentials (
  token_sha256 text PRIMARY KEY,
  service      text NOT NULL,
  created_at   timestamptz NOT NULL DEFAULT now(),
  revoked_at   timestamptz
);

-- Tokens used so far today, per service.
CREATE TABLE IF NOT EXISTS usage_counters (
  service text NOT NULL,
  day     date NOT NULL DEFAULT current_date,
  used    bigint NOT NULL DEFAULT 0,
  PRIMARY KEY (service, day)
);

-- Every call that reached the gateway: who, which model, how many tokens, and what was decided.
CREATE TABLE IF NOT EXISTS model_usage (
  id       serial PRIMARY KEY,
  ts       timestamptz NOT NULL DEFAULT now(),
  service  text NOT NULL,
  model    text NOT NULL,
  tokens   bigint NOT NULL,
  decision text NOT NULL,
  status   int NOT NULL
);

-- One alert per service per day.
CREATE TABLE IF NOT EXISTS usage_alerts (
  id      serial PRIMARY KEY,
  ts      timestamptz NOT NULL DEFAULT now(),
  service text NOT NULL,
  day     date NOT NULL DEFAULT current_date,
  reason  text NOT NULL,
  owner   text,
  UNIQUE (service, day)
);

-- Two logins, neither of them the database owner. The gateway's runs in the gateway: it can read credentials, count, log and raise alerts,
-- and nothing else (it cannot mint, change or delete a credential, and it cannot delete a log row or an alert). The administrator's login is
-- carried only by ./findesk credential and the checker; no service and no running gateway process holds it. The services have no login at all.
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'findesk_gateway') THEN CREATE ROLE findesk_gateway LOGIN PASSWORD 'findesk-gateway-lab-only'; END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'findesk_p13admin') THEN CREATE ROLE findesk_p13admin LOGIN PASSWORD 'findesk-p13admin-lab-only'; END IF;
END $$;
REVOKE ALL ON service_credentials, usage_counters, model_usage, usage_alerts, services FROM findesk_gateway, findesk_p13admin;
GRANT SELECT ON service_credentials TO findesk_gateway;
GRANT SELECT, INSERT, UPDATE ON usage_counters TO findesk_gateway;
GRANT INSERT ON model_usage, usage_alerts TO findesk_gateway;
GRANT USAGE ON SEQUENCE model_usage_id_seq, usage_alerts_id_seq TO findesk_gateway;
GRANT SELECT (name, owner) ON services TO findesk_gateway;
GRANT SELECT, INSERT, UPDATE ON service_credentials TO findesk_p13admin;
GRANT SELECT, INSERT, UPDATE, DELETE, TRUNCATE ON usage_counters, model_usage, usage_alerts TO findesk_p13admin;
GRANT USAGE ON SEQUENCE model_usage_id_seq, usage_alerts_id_seq TO findesk_p13admin;
GRANT SELECT ON services TO findesk_p13admin;
