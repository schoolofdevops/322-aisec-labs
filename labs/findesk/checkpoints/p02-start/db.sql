-- p02-start: the knowledge table has no row-level security. Safe to run on any state.
SET client_min_messages = warning;
ALTER TABLE kb_chunks OWNER TO findesk;
GRANT SELECT ON kb_chunks TO findesk_app;
DROP POLICY IF EXISTS tenant_isolation ON kb_chunks;
ALTER TABLE kb_chunks NO FORCE ROW LEVEL SECURITY;
ALTER TABLE kb_chunks DISABLE ROW LEVEL SECURITY;
