-- p09-start: every alert open, no runs, no actions, an empty vault. Safe to run on any state. The tables come from data/seed/09-alerts.sql.
UPDATE alerts SET status = 'open';
TRUNCATE alert_actions, triage_runs, vault;
