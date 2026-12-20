-- Project 13: the services that call the model, and who owns each one. Synthetic. Used to say whom an alert is for.
CREATE TABLE IF NOT EXISTS services (
  name  text PRIMARY KEY,
  owner text NOT NULL
);
INSERT INTO services (name, owner) VALUES
  ('search',     'Search team (search-oncall)'),
  ('summarizer', 'Support tooling team (tooling-oncall)'),
  ('reports',    'Payments reporting team (reports-oncall)')
ON CONFLICT DO NOTHING;
