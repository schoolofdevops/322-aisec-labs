-- p02-reference: row-level security on, forced, with the tenant policy. Safe to run on any state.
SET client_min_messages = warning;
DROP POLICY IF EXISTS tenant_isolation ON kb_chunks;
ALTER TABLE kb_chunks ENABLE ROW LEVEL SECURITY;
ALTER TABLE kb_chunks FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON kb_chunks FOR SELECT
  USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::int);
