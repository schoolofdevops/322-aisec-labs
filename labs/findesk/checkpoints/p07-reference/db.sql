-- p07-reference: the database rules of the lesson, the second lock under the code, and the vault. Safe to run on any state.
-- A unique rule cannot be added over rows that already break it, so rows the abuse script wrote are removed first.
SET client_min_messages = warning;
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'never_over_refund') THEN
    DELETE FROM partner_refunds;
    DELETE FROM partner_payments;
    ALTER TABLE partner_payments ADD CONSTRAINT never_over_refund CHECK (refunded_cents <= amount);
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'refunds_idempotency_unique') THEN
    ALTER TABLE partner_refunds ADD CONSTRAINT refunds_idempotency_unique UNIQUE (tenant_id, idempotency_key);
  END IF;
END $$;

-- The partner API's vault: database rules that hold whatever the application code does, including code that uses the partner login directly.
-- Safe to run more than once. They are written for the partner tables only; nothing in the Project 03 approval path changes except one added rule on the ledger.
SET client_min_messages = warning;

-- 1. What the partner login may write: the columns the guarded statement needs, and no delete. It cannot change an amount, a tenant or a refund row.
REVOKE ALL ON partner_refunds, partner_payments FROM findesk_partner;
GRANT SELECT ON partner_refunds, partner_payments TO findesk_partner;
GRANT INSERT (tenant_id, payment_id, recipient, amount, currency, key_id, idempotency_key, request_digest) ON partner_refunds TO findesk_partner;
GRANT INSERT (payment_id, tenant_id, amount) ON partner_payments TO findesk_partner;
GRANT UPDATE (refunded_cents) ON partner_payments TO findesk_partner;

-- 2. A payment's counter row takes its tenant and amount from `payments`, never from the caller, and keeps them.
CREATE OR REPLACE FUNCTION partner_payment_is_the_payments() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE p payments%ROWTYPE;
BEGIN
  IF TG_OP = 'UPDATE' THEN
    IF NEW.payment_id <> OLD.payment_id OR NEW.tenant_id <> OLD.tenant_id OR NEW.amount <> OLD.amount THEN
      RAISE EXCEPTION 'a counter row keeps its payment, tenant and amount' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
  END IF;
  SELECT * INTO p FROM payments WHERE id = NEW.payment_id;
  IF NOT FOUND THEN RAISE EXCEPTION 'no such payment' USING ERRCODE = 'check_violation'; END IF;
  NEW.tenant_id := p.tenant_id;
  NEW.amount := p.amount;
  RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS partner_payment_is_the_payments ON partner_payments;
CREATE TRIGGER partner_payment_is_the_payments BEFORE INSERT OR UPDATE ON partner_payments FOR EACH ROW EXECUTE FUNCTION partner_payment_is_the_payments();

-- 3. A refund row is for the payment's own tenant, account and currency, and was written by a key of that tenant that may create refunds.
CREATE OR REPLACE FUNCTION partner_refund_is_the_payments() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE p payments%ROWTYPE;
BEGIN
  SELECT * INTO p FROM payments WHERE id = NEW.payment_id;
  IF NOT FOUND OR p.tenant_id <> NEW.tenant_id OR p.recipient_account <> NEW.recipient OR p.currency <> NEW.currency THEN
    RAISE EXCEPTION 'a partner refund goes to the payment''s own tenant, account and currency' USING ERRCODE = 'check_violation';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM api_keys k WHERE k.id = NEW.key_id AND k.tenant_id = NEW.tenant_id AND 'refund:create' = ANY (k.scopes)) THEN
    RAISE EXCEPTION 'a partner refund is written by a key of its own tenant that may create refunds' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS partner_refund_is_the_payments ON partner_refunds;
CREATE TRIGGER partner_refund_is_the_payments BEFORE INSERT ON partner_refunds FOR EACH ROW EXECUTE FUNCTION partner_refund_is_the_payments();

-- 4. At commit, a payment's counter equals the sum of its partner refunds, and the partner refunds plus the Project 03 ledger stay within the payment.
--    The lock is the one the Project 03 execute path takes for the same payment, so the two paths check one after the other.
CREATE OR REPLACE FUNCTION partner_counter_matches_rows() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE counted bigint; partner_total bigint; ledger_total bigint; paid bigint;
BEGIN
  PERFORM pg_advisory_xact_lock(NEW.payment_id::bigint);
  SELECT refunded_cents INTO counted FROM partner_payments WHERE payment_id = NEW.payment_id;
  SELECT coalesce(sum(amount), 0) INTO partner_total FROM partner_refunds WHERE payment_id = NEW.payment_id;
  SELECT coalesce(sum(amount), 0) INTO ledger_total FROM refunds WHERE payment_id = NEW.payment_id;
  SELECT amount INTO paid FROM payments WHERE id = NEW.payment_id;
  IF coalesce(counted, 0) <> partner_total THEN
    RAISE EXCEPTION 'the counter of a payment must equal the sum of its partner refunds' USING ERRCODE = 'check_violation';
  END IF;
  IF partner_total + ledger_total > paid THEN
    RAISE EXCEPTION 'the refunds of a payment cannot add up to more than the payment' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NULL;
END $$;
DROP TRIGGER IF EXISTS partner_refunds_match_the_counter ON partner_refunds;
CREATE CONSTRAINT TRIGGER partner_refunds_match_the_counter AFTER INSERT ON partner_refunds DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION partner_counter_matches_rows();
DROP TRIGGER IF EXISTS partner_payments_match_the_rows ON partner_payments;
CREATE CONSTRAINT TRIGGER partner_payments_match_the_rows AFTER INSERT OR UPDATE ON partner_payments DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION partner_counter_matches_rows();

-- 5. The other side: a Project 03 ledger row may not take a payment past what the partner API already refunded. Same lock, same payment.
CREATE OR REPLACE FUNCTION refunds_leave_what_partners_refunded() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = public AS $$
DECLARE ledger_total bigint; partner_total bigint; paid bigint;
BEGIN
  PERFORM pg_advisory_xact_lock(NEW.payment_id::bigint);
  SELECT amount INTO paid FROM payments WHERE id = NEW.payment_id;
  SELECT coalesce(sum(amount), 0) INTO ledger_total FROM refunds WHERE payment_id = NEW.payment_id;
  SELECT coalesce(sum(amount), 0) INTO partner_total FROM partner_refunds WHERE payment_id = NEW.payment_id;
  IF ledger_total + partner_total + NEW.amount > paid THEN
    RAISE EXCEPTION 'the ledger and the partner refunds of a payment cannot add up to more than the payment' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS refunds_leave_what_partners_refunded ON refunds;
CREATE TRIGGER refunds_leave_what_partners_refunded BEFORE INSERT ON refunds FOR EACH ROW EXECUTE FUNCTION refunds_leave_what_partners_refunded();
