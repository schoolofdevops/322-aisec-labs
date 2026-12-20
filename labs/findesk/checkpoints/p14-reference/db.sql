-- p14-reference: a backstop under the approval fix: one payout per approval, whatever the code does. Safe to run on any state.
SET client_min_messages = warning;
CREATE UNIQUE INDEX IF NOT EXISTS claim_payouts_one_per_approval ON claim_payouts (approval_id) WHERE approval_id IS NOT NULL;
