-- Row-level security for the knowledge table. The tenant of the request is read from the setting app.tenant_id, which the application sets for each transaction.
ALTER TABLE kb_chunks ENABLE ROW LEVEL SECURITY;
ALTER TABLE kb_chunks FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON kb_chunks FOR SELECT
  USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::int);
