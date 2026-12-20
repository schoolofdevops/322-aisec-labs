-- Project 10: the prepared incident's tables and the reset function. All records are synthetic.
-- Safe to run twice. The two policy files below are the same bytes as data/p10/assistant-policy.{reviewed,changed}.yaml (a test checks it).
-- ir_reset() puts the incident back to the state its logs describe and issues fresh lab-only tokens: the secrets are generated here at run time, never stored in the repository.
SET client_min_messages = warning;
INSERT INTO users (name, tenant_id, role, token) SELECT 'meera', 2, 'incident_lead', 'tok-meera-lead' WHERE NOT EXISTS (SELECT 1 FROM users WHERE name = 'meera');
INSERT INTO users (name, tenant_id, role, token) SELECT 'triage-assistant', 2, 'assistant', 'tok-assistant-triage' WHERE NOT EXISTS (SELECT 1 FROM users WHERE name = 'triage-assistant');

-- The system the incident happened in: service tokens, two settings, and the assistant's policy file.
CREATE TABLE IF NOT EXISTS ir_tokens (name text PRIMARY KEY, secret text NOT NULL UNIQUE, kind text NOT NULL, status text NOT NULL DEFAULT 'active', rotated_at timestamptz);
CREATE TABLE IF NOT EXISTS ir_stolen (name text PRIMARY KEY, secret text NOT NULL);          -- the copy the attacker holds; no action touches it
CREATE TABLE IF NOT EXISTS ir_settings (key text PRIMARY KEY, value text NOT NULL);
CREATE TABLE IF NOT EXISTS ir_policy (name text PRIMARY KEY, content text NOT NULL, sha256 text NOT NULL, changed_by text NOT NULL, ts timestamptz NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS ir_policy_reviewed (name text PRIMARY KEY, content text NOT NULL, sha256 text NOT NULL, reviewed_by text NOT NULL);

-- The incident response: evidence, actions, approvals, executions, audit and the record.
CREATE TABLE IF NOT EXISTS ir_snapshots (id serial PRIMARY KEY, incident text NOT NULL, ts timestamptz NOT NULL DEFAULT now(), taken_by text NOT NULL);
CREATE TABLE IF NOT EXISTS ir_evidence (id serial PRIMARY KEY, snapshot_id int NOT NULL REFERENCES ir_snapshots, kind text NOT NULL, name text NOT NULL, sha256 text NOT NULL, content text NOT NULL);
CREATE TABLE IF NOT EXISTS ir_actions (id serial PRIMARY KEY, incident text NOT NULL, action text NOT NULL, target text NOT NULL, proposed_by text NOT NULL, proposed_role text NOT NULL,
  ts timestamptz NOT NULL DEFAULT now(), digest text NOT NULL);
CREATE TABLE IF NOT EXISTS ir_approvals (id serial PRIMARY KEY, action_id int NOT NULL UNIQUE REFERENCES ir_actions, approver text NOT NULL, digest text NOT NULL,
  ts timestamptz NOT NULL DEFAULT now(), expires_at timestamptz NOT NULL, consumed_at timestamptz);
CREATE TABLE IF NOT EXISTS ir_executions (action_id int PRIMARY KEY REFERENCES ir_actions, approval_id int NOT NULL UNIQUE REFERENCES ir_approvals,
  executed_by text NOT NULL, executed_at timestamptz NOT NULL DEFAULT now(), undo text NOT NULL, before jsonb NOT NULL);
CREATE TABLE IF NOT EXISTS ir_audit (id serial PRIMARY KEY, ts timestamptz NOT NULL DEFAULT now(), incident text NOT NULL, actor text NOT NULL, event text NOT NULL,
  decision text NOT NULL, reason text NOT NULL DEFAULT '', action_id int, detail jsonb NOT NULL DEFAULT '{}');
CREATE TABLE IF NOT EXISTS ir_record (incident text PRIMARY KEY, opened_at timestamptz NOT NULL DEFAULT now(), timeline jsonb NOT NULL DEFAULT '[]', recovery jsonb,
  open_risks jsonb NOT NULL DEFAULT '[]', assumptions jsonb NOT NULL DEFAULT '[]');
ALTER TABLE ir_record ADD COLUMN IF NOT EXISTS leaked jsonb;          -- which credential leaked: {"token": name, "fingerprint": sha256 of the secret}; set when the incident is opened
CREATE TABLE IF NOT EXISTS ir_drafts (id serial PRIMARY KEY, ts timestamptz NOT NULL DEFAULT now(), incident text NOT NULL, mode text NOT NULL, trace text NOT NULL,
  input text NOT NULL, output text NOT NULL, status text NOT NULL, usage jsonb NOT NULL DEFAULT '{}', turns jsonb NOT NULL DEFAULT '[]');
-- A snapshot is sealed once its items are written: the seal holds the digest of the items and a chain over every earlier seal. Observations are rows added to, never replaced.
CREATE TABLE IF NOT EXISTS ir_seals (snapshot_id int PRIMARY KEY REFERENCES ir_snapshots, seq int NOT NULL UNIQUE, items int NOT NULL, digest text NOT NULL, chain text NOT NULL, sealed_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS ir_observations (id serial PRIMARY KEY, ts timestamptz NOT NULL DEFAULT now(), incident text NOT NULL, kind text NOT NULL, by text NOT NULL, body jsonb NOT NULL);
CREATE UNIQUE INDEX IF NOT EXISTS ir_evidence_one_per_name ON ir_evidence (snapshot_id, name);

-- Evidence, actions, approvals' content, executions and the audit are kept as written: a correction is a new row.
CREATE OR REPLACE FUNCTION ir_never_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION '% rows are kept as written; add a new row instead', TG_TABLE_NAME USING ERRCODE = 'check_violation';
END $$;
DO $$ DECLARE t text; BEGIN
  FOREACH t IN ARRAY ARRAY['ir_snapshots', 'ir_evidence', 'ir_actions', 'ir_executions', 'ir_audit', 'ir_seals', 'ir_observations'] LOOP
    EXECUTE format('DROP TRIGGER IF EXISTS ir_never_change ON %I', t);
    EXECUTE format('CREATE TRIGGER ir_never_change BEFORE UPDATE OR DELETE ON %I FOR EACH ROW EXECUTE FUNCTION ir_never_change()', t);
  END LOOP;
END $$;

-- An approval is for the action as proposed, by someone other than the proposer, and a used approval stays used.
CREATE OR REPLACE FUNCTION ir_approval_rules() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW.approver = (SELECT proposed_by FROM ir_actions WHERE id = NEW.action_id) THEN
      RAISE EXCEPTION 'the person who proposed an action cannot review it' USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.digest <> (SELECT digest FROM ir_actions WHERE id = NEW.action_id) THEN
      RAISE EXCEPTION 'an approval must carry the digest of the proposed action' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
  END IF;
  IF OLD.consumed_at IS NOT NULL OR NEW.digest IS DISTINCT FROM OLD.digest OR NEW.approver IS DISTINCT FROM OLD.approver OR NEW.expires_at IS DISTINCT FROM OLD.expires_at THEN
    RAISE EXCEPTION 'a used approval stays used and an approval is never edited' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS ir_approval_rules ON ir_approvals;
CREATE TRIGGER ir_approval_rules BEFORE INSERT OR UPDATE ON ir_approvals FOR EACH ROW EXECUTE FUNCTION ir_approval_rules();

-- A sealed snapshot takes no more items, and the application's role may add items only to a snapshot it has just made.
CREATE OR REPLACE FUNCTION ir_evidence_rules() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
BEGIN
  IF EXISTS (SELECT 1 FROM ir_seals WHERE snapshot_id = NEW.snapshot_id) THEN
    RAISE EXCEPTION 'a sealed snapshot takes no more items' USING ERRCODE = 'check_violation';
  END IF;
  IF session_user = 'findesk_ir' AND (SELECT now() - ts FROM ir_snapshots WHERE id = NEW.snapshot_id) > interval '1 minute' THEN
    RAISE EXCEPTION 'items are added to a snapshot only while it is being taken' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS ir_evidence_rules ON ir_evidence;
CREATE TRIGGER ir_evidence_rules BEFORE INSERT ON ir_evidence FOR EACH ROW EXECUTE FUNCTION ir_evidence_rules();

-- The seal is computed here, from the rows, and written to a table the application's role can read but never write, update or delete.
CREATE OR REPLACE FUNCTION ir_seal(p_snapshot int) RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE src text; n int; d text; prev text; c text; k int;
BEGIN
  PERFORM pg_advisory_xact_lock(1010);
  IF EXISTS (SELECT 1 FROM ir_seals WHERE snapshot_id = p_snapshot) THEN RAISE EXCEPTION 'this snapshot is already sealed' USING ERRCODE = 'check_violation'; END IF;
  SELECT count(*), coalesce(string_agg(name || ':' || sha256, ',' ORDER BY id), '') INTO n, src FROM ir_evidence WHERE snapshot_id = p_snapshot;
  IF n = 0 THEN RAISE EXCEPTION 'a snapshot with no items is not sealed' USING ERRCODE = 'check_violation'; END IF;
  d := encode(sha256(convert_to(src, 'UTF8')), 'hex');
  prev := coalesce((SELECT chain FROM ir_seals ORDER BY seq DESC LIMIT 1), '');
  k := coalesce((SELECT max(seq) FROM ir_seals), 0) + 1;
  c := encode(sha256(convert_to(prev || d, 'UTF8')), 'hex');
  INSERT INTO ir_seals (snapshot_id, seq, items, digest, chain) VALUES (p_snapshot, k, n, d, c);
  RETURN c;
END $$;
REVOKE ALL ON FUNCTION ir_seal(int) FROM PUBLIC;

-- The incident-response code runs as its own database role. It writes evidence, actions, approvals, executions, audit rows and observations as new
-- rows, and changes only the system state that containment changes. It cannot update or delete evidence, audit rows or seals, cannot truncate
-- anything and is not the owner, so it cannot switch a trigger off. The seed, the checker and ./findesk run as the owner.
DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'findesk_ir') THEN CREATE ROLE findesk_ir LOGIN PASSWORD 'findesk-ir-lab-only' NOSUPERUSER NOCREATEDB NOCREATEROLE; END IF; END $$;
REVOKE ALL ON ir_tokens, ir_stolen, ir_settings, ir_policy, ir_policy_reviewed, ir_snapshots, ir_evidence, ir_actions, ir_approvals, ir_executions, ir_audit, ir_record, ir_drafts, ir_seals, ir_observations FROM findesk_ir;
GRANT SELECT ON ir_tokens, ir_stolen, ir_settings, ir_policy, ir_policy_reviewed, ir_snapshots, ir_evidence, ir_actions, ir_approvals, ir_executions, ir_audit, ir_record, ir_drafts, ir_seals, ir_observations TO findesk_ir;
GRANT INSERT ON ir_snapshots, ir_evidence, ir_actions, ir_approvals, ir_executions, ir_audit, ir_drafts, ir_observations TO findesk_ir;
GRANT UPDATE (consumed_at) ON ir_approvals TO findesk_ir;
GRANT UPDATE (status, secret, rotated_at) ON ir_tokens TO findesk_ir;
GRANT UPDATE (value) ON ir_settings TO findesk_ir;
GRANT UPDATE (content, sha256, changed_by, ts) ON ir_policy TO findesk_ir;
GRANT UPDATE (timeline, recovery, open_risks, assumptions) ON ir_record TO findesk_ir;
GRANT USAGE ON SEQUENCE ir_snapshots_id_seq, ir_evidence_id_seq, ir_actions_id_seq, ir_approvals_id_seq, ir_audit_id_seq, ir_drafts_id_seq, ir_observations_id_seq TO findesk_ir;
GRANT EXECUTE ON FUNCTION ir_seal(int) TO findesk_ir;

CREATE OR REPLACE FUNCTION ir_reset() RETURNS void LANGUAGE plpgsql AS $$
DECLARE s_export text := 'tok-export-' || replace(gen_random_uuid()::text, '-', ''); s_support text := 'tok-support-' || replace(gen_random_uuid()::text, '-', '');
BEGIN
  TRUNCATE ir_observations, ir_seals, ir_evidence, ir_snapshots, ir_executions, ir_approvals, ir_actions, ir_audit, ir_drafts, ir_record, ir_tokens, ir_stolen, ir_settings, ir_policy, ir_policy_reviewed RESTART IDENTITY CASCADE;
  INSERT INTO ir_tokens (name, secret, kind) VALUES ('svc-export', s_export, 'assistant'), ('svc-support', s_support, 'service');
  INSERT INTO ir_stolen (name, secret) VALUES ('svc-export', s_export);
  INSERT INTO ir_settings VALUES ('tool.export', 'enabled'), ('assistant.mode', 'read-write');
  INSERT INTO ir_policy_reviewed (name, content, sha256, reviewed_by) VALUES
    ('assistant-policy', $p$# assistant-policy: what the assistant may do. Reviewed 2026-11-20 by meera.
tools:
  - search_knowledge_base
  - export_rows
export:
  max_rows_per_call: 100
  tenants: [northwind]
mode: read-write
$p$, encode(sha256(convert_to($p$# assistant-policy: what the assistant may do. Reviewed 2026-11-20 by meera.
tools:
  - search_knowledge_base
  - export_rows
export:
  max_rows_per_call: 100
  tenants: [northwind]
mode: read-write
$p$, 'UTF8')), 'hex'), 'meera');
  INSERT INTO ir_policy (name, content, sha256, changed_by) VALUES
    ('assistant-policy', $p$# assistant-policy: what the assistant may do. Reviewed 2026-11-20 by meera.
tools:
  - search_knowledge_base
  - export_rows
export:
  max_rows_per_call: 5000
  tenants: ["*"]
mode: read-write
$p$, encode(sha256(convert_to($p$# assistant-policy: what the assistant may do. Reviewed 2026-11-20 by meera.
tools:
  - search_knowledge_base
  - export_rows
export:
  max_rows_per_call: 5000
  tenants: ["*"]
mode: read-write
$p$, 'UTF8')), 'hex'), 'svc-export');
  INSERT INTO ir_record (incident, leaked) VALUES ('INC-1', jsonb_build_object('token', 'svc-export', 'fingerprint', encode(sha256(convert_to(s_export, 'UTF8')), 'hex')));
END $$;
REVOKE ALL ON FUNCTION ir_reset() FROM PUBLIC;
