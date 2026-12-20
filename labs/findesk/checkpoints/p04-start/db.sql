-- p04-start: the audit table of the MCP server. Safe to run on any state.
SET client_min_messages = warning;
CREATE TABLE IF NOT EXISTS mcp_audit (
  id       serial PRIMARY KEY,
  ts       timestamptz NOT NULL DEFAULT now(),
  tool     text NOT NULL,
  user_name text,
  tenant_id int,
  decision text NOT NULL,          -- allow: the tool ran. refuse: it did not.
  reason   text,
  args     jsonb
);
