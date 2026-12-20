"""Project 12: the small service that runs as the API, the model gateway, the database stand-in and the model stand-in in the cluster.
Tests run in the workload image: ./findesk test p12"""
import json
import sys
import unittest

sys.path.insert(0, "/srv")
try:
    import workload  # noqa: E402
except ImportError:      # the app container (./findesk test all) does not carry the workload image's code: ./findesk test p12 runs these in that image
    raise unittest.SkipTest("run these with ./findesk test p12")

KEY = "lab-only-fake-model-key-for-tests"


def up(*hosts):
    """A dial function that reaches only the named host:port pairs."""
    return lambda host, port: (host, port) in hosts


class WorkloadTests(unittest.TestCase):
    def test_every_role_answers_healthz(self):
        for role in ("api", "gateway", "database", "model"):
            status, body = workload.respond(role, "GET", "/healthz", env={}, dial=up())
            assert status == 200 and json.loads(body)["role"] == role


    def test_unknown_path_is_404(self):
        assert workload.respond("api", "GET", "/nope", env={}, dial=up())[0] == 404


    def test_api_ask_needs_the_gateway_and_the_database(self):
        both = up(("gateway", 9100), ("database", 5432))
        status, body = workload.respond("api", "GET", "/ask", env={}, dial=both)
        assert status == 200
        assert json.loads(body) == {"gateway": "answered", "database": "reachable"}


    def test_api_ask_reports_a_blocked_database_without_failing_the_request_silently(self):
        only_gateway = up(("gateway", 9100))
        status, body = workload.respond("api", "GET", "/ask", env={}, dial=only_gateway)
        assert status == 502
        assert json.loads(body)["database"] == "unreachable"


    def test_api_ask_is_502_when_the_gateway_is_blocked(self):
        only_db = up(("database", 5432))
        status, body = workload.respond("api", "GET", "/ask", env={}, dial=only_db)
        assert status == 502
        assert json.loads(body)["gateway"] == "unreachable"


    def test_gateway_completes_only_when_the_model_stand_in_is_reachable(self):
        model = up(("model-api.outside.svc.cluster.local", 8443))
        ok = workload.respond("gateway", "GET", "/v1/complete", env={"MODEL_API_KEY": KEY}, dial=model)
        assert ok[0] == 200 and json.loads(ok[1])["answer"] == "stand-in answer"
        blocked = workload.respond("gateway", "GET", "/v1/complete", env={"MODEL_API_KEY": KEY}, dial=up())
        assert blocked[0] == 502


    def test_gateway_without_a_key_refuses(self):
        model = up(("model-api.outside.svc.cluster.local", 8443))
        status, _ = workload.respond("gateway", "GET", "/v1/complete", env={}, dial=model)
        assert status == 401


    def test_the_key_never_appears_in_a_response(self):
        model = up(("model-api.outside.svc.cluster.local", 8443))
        for path in ("/healthz", "/v1/complete", "/ask"):
            _, body = workload.respond("gateway", "GET", path, env={"MODEL_API_KEY": KEY}, dial=model)
            assert KEY not in body


    def test_database_stand_in_has_a_banner(self):
        assert workload.banner("database").startswith("FINDESK-DB-STAND-IN")
        assert workload.banner("api") == ""


    def test_port_of_each_role(self):
        assert [workload.port("api"), workload.port("gateway"), workload.port("database"), workload.port("model")] == [8000, 9100, 5432, 8443]

if __name__ == "__main__":
    unittest.main()
