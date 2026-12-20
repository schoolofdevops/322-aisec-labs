-- The database rules of Project 03. Safe to run more than once.
SET client_min_messages = warning;

-- 1. The agent's database credential may read and propose. It may not write the ledger.
REVOKE INSERT, SELECT ON refunds FROM findesk_agent;
REVOKE USAGE ON SEQUENCE refunds_id_seq FROM findesk_agent;

-- 2. A ledger row must be the action of an approval that was used: same tenant, payment, recipient, amount and currency, and the
--    payment must belong to that tenant and hold that currency. The function reads other tables as the schema owner.
CREATE OR REPLACE FUNCTION refunds_match_approval() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM approvals a JOIN proposals p ON p.id = a.proposal_id JOIN payments y ON y.id = p.payment_id
                 WHERE a.id = NEW.approval_id AND a.consumed_at IS NOT NULL AND a.tenant_id = NEW.tenant_id
                   AND p.payment_id = NEW.payment_id AND p.recipient = NEW.recipient AND p.amount = NEW.amount AND p.currency = NEW.currency
                   AND y.tenant_id = NEW.tenant_id AND y.currency = NEW.currency) THEN
    RAISE EXCEPTION 'a ledger row must be the action of an approval that was used' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS refunds_match_approval ON refunds;
CREATE TRIGGER refunds_match_approval BEFORE INSERT ON refunds FOR EACH ROW EXECUTE FUNCTION refunds_match_approval();

-- 3. One ledger row per approval, and every new row names its approval. Rows written before this file ran are left as they are.
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_indexes WHERE indexname = 'refunds_one_per_approval') THEN
    EXECUTE format('CREATE UNIQUE INDEX refunds_one_per_approval ON refunds (approval_id) WHERE id > %s', (SELECT coalesce(max(id), 0) FROM refunds));
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'refunds_name_an_approval') THEN
    ALTER TABLE refunds ADD CONSTRAINT refunds_name_an_approval CHECK (approval_id IS NOT NULL) NOT VALID;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'approvals_are_bounded') THEN
    ALTER TABLE approvals ADD CONSTRAINT approvals_are_bounded
      CHECK (digest IS NOT NULL AND expires_at IS NOT NULL AND expires_at <= ts + interval '60 minutes') NOT VALID;
  END IF;
END $$;

-- 4. A used approval stays used, and a proposal never changes: a correction is a new proposal.
CREATE OR REPLACE FUNCTION approvals_stay_used() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.consumed_at IS NOT NULL AND NEW.consumed_at IS DISTINCT FROM OLD.consumed_at THEN
    RAISE EXCEPTION 'a used approval cannot be reset' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS approvals_stay_used ON approvals;
CREATE TRIGGER approvals_stay_used BEFORE UPDATE ON approvals FOR EACH ROW EXECUTE FUNCTION approvals_stay_used();

CREATE OR REPLACE FUNCTION proposals_never_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'a proposal cannot be changed or deleted; make a new one' USING ERRCODE = 'check_violation';
END $$;
DROP TRIGGER IF EXISTS proposals_never_change ON proposals;
CREATE TRIGGER proposals_never_change BEFORE UPDATE OR DELETE ON proposals FOR EACH ROW EXECUTE FUNCTION proposals_never_change();

-- 5. The database fills in which role wrote a row, and each role writes only its own kind of audit row.
CREATE OR REPLACE FUNCTION role_from_the_session() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  NEW.db_role := current_user;
  IF TG_TABLE_NAME = 'refund_audit' THEN
    IF (current_user = 'findesk_agent' AND NEW.event NOT IN ('tool_call', 'propose')) OR (current_user = 'findesk_exec' AND NEW.event NOT IN ('execute', 'execute_credit')) THEN
      RAISE EXCEPTION 'the role % may not write % audit rows', current_user, NEW.event USING ERRCODE = 'insufficient_privilege';
    END IF;
  END IF;
  RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS role_from_the_session ON refund_audit;
CREATE TRIGGER role_from_the_session BEFORE INSERT ON refund_audit FOR EACH ROW EXECUTE FUNCTION role_from_the_session();
DROP TRIGGER IF EXISTS role_from_the_session ON proposals;
CREATE TRIGGER role_from_the_session BEFORE INSERT ON proposals FOR EACH ROW EXECUTE FUNCTION role_from_the_session();
