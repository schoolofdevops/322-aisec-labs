-- Project 13: the gateway's own database and login, made once by the gwdb container as the database owner. Safe to run again.
SELECT 'CREATE ROLE litellm LOGIN PASSWORD ''litellm-lab-only''' WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'litellm') \gexec
SELECT 'CREATE DATABASE litellm OWNER litellm' WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'litellm') \gexec
