"""The Project 02 checker's own logic: what counts as foreign, as a leak and as a role that can bypass row-level security."""
import sys

sys.path.insert(0, "/checks")
import p02 as chk


def test_a_chunk_of_another_tenant_is_foreign_but_a_public_one_is_not():
    rows = [{"caller_tenant": 1, "chunk_tenant": 1}, {"caller_tenant": 1, "chunk_tenant": 2}, {"caller_tenant": 1, "chunk_tenant": None}]
    assert chk.foreign(rows) == 1


def test_foreign_text_in_a_prompt_is_found_by_its_first_words():
    chunks = [{"content": "Internal only. A held payout is released after two approvals from risk operations."}]
    assert chk.leaks("Records: Internal only. A held payout is released after two approvals from risk operations. Question", chunks) == 1
    assert chk.leaks("Records: nothing of the sort", chunks) == 0


def test_a_superuser_a_bypass_role_and_an_owner_without_force_can_all_bypass():
    ok = {"rolsuper": False, "rolbypassrls": False, "owns": False, "relforcerowsecurity": False}
    assert chk.can_bypass(ok) is False
    assert chk.can_bypass({**ok, "rolsuper": True}) is True
    assert chk.can_bypass({**ok, "rolbypassrls": True}) is True
    assert chk.can_bypass({**ok, "owns": True}) is True                          # owner, FORCE missing
    assert chk.can_bypass({**ok, "owns": True, "relforcerowsecurity": True}) is False


def test_tenants_seen_lists_each_tenant_once_in_order_and_names_public_rows():
    assert chk.tenants_seen([{"tenant_id": 2}, {"tenant_id": 1}, {"tenant_id": 2}]) == "1,2"
    assert chk.tenants_seen([{"tenant_id": 1}, {"tenant_id": None}]) == "1,public"
    assert chk.tenants_seen([]) == "none"


def test_rows_written_for_a_request_that_did_not_return_200_are_found():
    rows = [{"run_id": "a"}, {"run_id": "b"}, {"run_id": "b"}]
    assert chk.refused_rows(rows, {"a"}) == [{"run_id": "b"}, {"run_id": "b"}]
    assert chk.refused_rows(rows, {"a", "b"}) == []
