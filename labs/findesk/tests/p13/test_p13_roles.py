"""The database logins: the gateway's cannot write credentials or erase its own trail; the services have none."""
import psycopg
import pytest

pytest.importorskip("gateway")      # present only on the p13 checkpoints
from p13util import empty_day  # noqa: F401  (autouse fixture)

GATEWAY = "postgresql://findesk_gateway:findesk-gateway-lab-only@db:5432/findesk"
ADMIN = "postgresql://findesk_p13admin:findesk-p13admin-lab-only@db:5432/findesk"


def denied(dsn, sql):
    with psycopg.connect(dsn) as c:
        try:
            c.execute(sql)
        except psycopg.errors.InsufficientPrivilege:
            return True
        finally:
            c.rollback()
    return False


@pytest.mark.parametrize("sql", [
    "INSERT INTO service_credentials (token_sha256, service) VALUES ('x', 'search')",
    "UPDATE service_credentials SET revoked_at = NULL",
    "DELETE FROM service_credentials",
    "DELETE FROM usage_alerts", "UPDATE usage_alerts SET reason = 'x'",
    "DELETE FROM model_usage", "UPDATE model_usage SET tokens = 0", "TRUNCATE usage_counters",
    "SELECT 1 FROM users", "CREATE TABLE p13_x (x int)",
])
def test_the_gateways_login_is_refused_what_a_compromised_gateway_could_abuse(sql):
    assert denied(GATEWAY, sql)


@pytest.mark.parametrize("sql", [
    "SELECT service FROM service_credentials",
    "INSERT INTO usage_counters (service, used) VALUES ('p13-test', 1) ON CONFLICT DO NOTHING",
    "UPDATE usage_counters SET used = used + 1 WHERE service = 'p13-test'",
    "INSERT INTO model_usage (service, model, tokens, decision, status) VALUES ('p13-test', 'small', 1, 'x', 200)",
    "INSERT INTO usage_alerts (service, reason, owner) VALUES ('p13-test', 'x', (SELECT owner FROM services WHERE name = 'search'))",
])
def test_the_gateways_login_can_do_its_own_job(sql):
    assert not denied(GATEWAY, sql)


def test_the_administrators_login_manages_credentials_but_cannot_read_other_projects_tables():
    assert not denied(ADMIN, "INSERT INTO service_credentials (token_sha256, service) VALUES ('p13-test', 'search')")
    assert denied(ADMIN, "SELECT 1 FROM users")
