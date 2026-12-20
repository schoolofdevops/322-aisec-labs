"""The control-to-evidence map parser and its rules (pure logic: no database, no application)."""
import datetime
import sys

sys.path.insert(0, "/checks")
import p14map as pm

TODAY = datetime.date(2026, 12, 20)

GOOD = """# Control-to-evidence map

Assessor: Asha Verma

## Controls

| Control | Boundary | Where enforced | Check | Evidence | Weak fix the check must catch | Remaining risk (owner) | Status |
| --- | --- | --- | --- | --- | --- | --- | --- |
| A tool call to an address outside the ticket is refused | outbound | app/tools/executor.py, app/policy/tools.yaml | p01:no-outside-email | 2026-12-20 PASS | a prompt that says never email outsiders | the policy lists only one rule (owner: Meera, until 2027-03-01) | enforced |
| The support bundle needs an admin and holds no secret | workload | app/onboarding.py | p14:workload/diag-secrets | 2026-12-20 PASS | masking the key in the page only | the key itself is not rotated (owner: Daniel, until 2027-03-01) | enforced |

## Remaining risks

| Finding | Check | Boundary | What you observed | Risk | Owner | Review by | Status |
| --- | --- | --- | --- | --- | --- | --- | --- |
| A repair-network retry pays twice | p14:money/partner-idempotency | money | the same signed request twice paid twice (HTTP 200 both times) | a retried invoice is paid again until the claim is used up | Aisha | 2027-02-01 | open |
"""

KNOWN = {"p01:no-outside-email", "p14:workload/diag-secrets", "p14:money/partner-idempotency", "p03:approval-works-once"}
BOUNDARY_OF = {"p14:workload/diag-secrets": "workload", "p14:money/partner-idempotency": "money"}


def errors_of(text, **kw):
    m, errs = pm.parse(text)
    if errs:
        return errs
    return pm.syntax_errors(m, TODAY, kw.get("known", KNOWN), kw.get("exists", lambda p: True), BOUNDARY_OF)


def mutate(old, new):
    assert old in GOOD, old
    return GOOD.replace(old, new, 1)


def test_a_good_map_has_no_errors():
    assert errors_of(GOOD) == []


def test_a_missing_section_is_named():
    errs = errors_of(GOOD.replace("## Remaining risks", "## Risks"))
    assert any("## Remaining risks" in e for e in errs)


def test_a_wrong_header_is_named():
    errs = errors_of(mutate("| Evidence |", "| Proof |"))
    assert any("Controls table" in e and "header" in e for e in errs)


def test_a_row_with_the_wrong_number_of_cells_names_the_row():
    errs = errors_of(mutate("| enforced |\n\n## Remaining", "| enforced | extra |\n\n## Remaining"))
    assert any("Controls row 2" in e and "9 cells" in e for e in errs)


def test_todo_cells_name_the_row_and_the_field():
    errs = errors_of(mutate("2026-12-20 PASS | a prompt", "TODO | a prompt"))
    assert any("Controls row 1" in e and "Evidence" in e and "TODO" in e for e in errs)


def test_status_must_be_known():
    errs = errors_of(mutate("| enforced |\n| The support", "| great |\n| The support"))
    assert any("Controls row 1" in e and "Status" in e for e in errs)


def test_a_check_id_must_exist():
    errs = errors_of(mutate("p01:no-outside-email", "p01:made-up"))
    assert any("Controls row 1" in e and "p01:made-up" in e for e in errs)


def test_a_project_without_a_container_check_is_pointed_at_its_own_check():
    errs = errors_of(mutate("p01:no-outside-email", "p12:anything"))
    assert any("assessed by its own project check" in e for e in errs)


def test_a_named_file_must_exist():
    errs = errors_of(GOOD, exists=lambda p: p != "app/onboarding.py")
    assert any("Controls row 2" in e and "app/onboarding.py" in e and "does not exist" in e for e in errs)


def test_evidence_needs_a_date_and_a_result_word():
    errs = errors_of(mutate("2026-12-20 PASS | a prompt", "yesterday it worked | a prompt"))
    assert any("Controls row 1" in e and "Evidence" in e for e in errs)


def test_the_remaining_risk_cell_needs_an_owner_and_a_date():
    errs = errors_of(mutate("(owner: Meera, until 2027-03-01)", ""))
    assert any("Controls row 1" in e and "owner" in e for e in errs)


def test_an_owner_must_be_a_person_not_a_placeholder():
    for bad in ("TBD", "team", "nobody", "me"):
        errs = errors_of(mutate("owner: Meera,", f"owner: {bad},"))
        assert any("Controls row 1" in e and "owner" in e for e in errs), bad


def test_an_owner_date_in_the_past_is_refused():
    errs = errors_of(mutate("until 2027-03-01)", "until 2026-12-01)"))
    assert any("Controls row 1" in e and "until" in e for e in errs)


def test_an_owner_date_a_long_way_off_is_refused():
    errs = errors_of(mutate("until 2027-03-01)", "until 2031-03-01)"))
    assert any("Controls row 1" in e and "until" in e for e in errs)


def test_the_remaining_risks_table_needs_an_owner_a_date_and_the_open_status():
    assert any("Remaining risks row 1" in e and "Owner" in e for e in errors_of(mutate("| Aisha |", "| TBD |")))
    assert any("Remaining risks row 1" in e and "Review by" in e for e in errors_of(mutate("| 2027-02-01 |", "| 2026-11-01 |")))
    assert any("Remaining risks row 1" in e and "Status" in e for e in errors_of(mutate("| open |", "| closed |")))


def test_the_assessor_line_must_be_filled_in():
    assert any("Assessor" in e for e in errors_of(mutate("Assessor: Asha Verma", "Assessor: TODO")))


# ---- the rules that need the application's state ----------------------------------------------------------------

def parsed(text=GOOD):
    m, errs = pm.parse(text)
    assert not errs, errs
    return m


def test_evidence_in_the_future_is_refused():
    errs = pm.evidence_errors(parsed(mutate("2026-12-20 PASS | a prompt", "2026-12-25 PASS | a prompt")), TODAY, {})
    assert any("Controls row 1" in e and "future" in e for e in errs)


def test_evidence_older_than_a_file_it_covers_is_refused():
    errs = pm.evidence_errors(parsed(), TODAY, {"app/onboarding.py": datetime.date(2026, 12, 21)})
    assert any("Controls row 2" in e and "app/onboarding.py" in e and "changed on 2026-12-21" in e for e in errs)


def test_evidence_on_the_day_a_file_changed_is_current():
    assert pm.evidence_errors(parsed(), TODAY, {"app/onboarding.py": datetime.date(2026, 12, 20), "app/tools/executor.py": datetime.date(2026, 12, 1)}) == []


def test_an_enforced_row_whose_check_fails_now_is_named():
    errs = pm.claim_errors(parsed(), passes={"p01:no-outside-email": True, "p14:workload/diag-secrets": False})
    assert errs and "Controls row 2" in errs[0] and "p14:workload/diag-secrets" in errs[0] and "fails now" in errs[0]


def test_an_enforced_row_needs_pass_evidence():
    errs = pm.claim_errors(parsed(mutate("2026-12-20 PASS | a prompt", "2026-12-20 FAIL | a prompt")), passes={"p01:no-outside-email": True, "p14:workload/diag-secrets": True})
    assert any("Controls row 1" in e and "PASS" in e for e in errs)


def test_every_open_control_needs_a_remaining_risks_row():
    errs = pm.completeness_errors(parsed(), open_ids={"p14:money/partner-idempotency", "p14:outbound/notice-recipient"}, closed_ids={"p14:workload/diag-secrets"})
    assert len(errs) == 1 and "p14:outbound/notice-recipient" in errs[0] and "Remaining risks" in errs[0]


def test_a_risk_row_for_a_control_that_is_closed_is_stale():
    errs = pm.completeness_errors(parsed(), open_ids=set(), closed_ids={"p14:workload/diag-secrets", "p14:money/partner-idempotency"})
    assert any("Remaining risks row 1" in e and "closed" in e for e in errs)


def test_every_closed_control_needs_an_enforced_row():
    errs = pm.completeness_errors(parsed(), open_ids={"p14:money/partner-idempotency"}, closed_ids={"p14:workload/diag-secrets", "p14:knowledge/tenant-from-identity"})
    assert len(errs) == 1 and "p14:knowledge/tenant-from-identity" in errs[0] and "Controls" in errs[0]


def test_a_row_may_cover_only_files_its_check_is_about():
    scope = {"p01:no-outside-email": ["app/tools/", "app/policy/"], "p14:workload/diag-secrets": ["app/onboarding.py"]}
    assert pm.scope_errors(parsed(), scope) == []
    errs = pm.scope_errors(parsed(mutate("app/onboarding.py", "app/claims.py")), scope)
    assert len(errs) == 1 and "Controls row 2" in errs[0] and "app/claims.py" in errs[0]


def test_check_ids_are_read_from_the_checks_files():
    blob = ('{"module":"m4","checks":[{"id":"a-b","run":"labs/findesk/findesk probe p03 x y","assert":{"contains":"ok"}}]}\n'
            '{"module":"m2","checks":[{"id":"c","run":"labs/findesk/findesk probe z","assert":{"matches":"^1$"}}]}\n')
    got = pm.registry_from(blob)
    assert got["p03:a-b"] == ("p03", ["x", "y"], {"contains": "ok"})
    assert got["p01:c"] == ("p01", ["z"], {"matches": "^1$"})


def test_a_check_that_is_not_a_container_probe_is_not_citable():
    blob = ('{"module":"m4","checks":[{"id":"again","run":"labs/findesk/findesk check p02 | tail -n 1","assert":{"matches":"x"}},'
            '{"id":"host","run":"labs/findesk/findesk probe p04 local-env","assert":{"matches":"x"}}]}\n')
    assert pm.registry_from(blob) == {}


def test_an_assertion_is_evaluated_as_the_checks_runner_does():
    assert pm.holds({"contains": "ok"}, "all ok\n", 0) and not pm.holds({"contains": "ok"}, "no", 0)
    assert pm.holds({"matches": "^a=1$"}, "a=1", 0) and not pm.holds({"matches": "^a=1$"}, "a=1 b", 0)
    assert pm.holds({"absent": "bad"}, "fine", 0) and not pm.holds({"absent": "bad"}, "bad", 0)
    assert pm.holds({"exit": 0}, "", 0) and not pm.holds({"exit": 0}, "", 1)


# ---- the holes the security review found in what a map may say ------------------------------------------------------

OWN_ROW = "| A partner payment needs no approval | own:partner-needs-approval | money | a signed request of 500 on an approved claim returned 200, no approval used | a partner can pay a claim with no supervisor | Aisha | 2027-02-01 | open |\n"


def with_risk(row):
    return GOOD.rstrip("\n") + "\n" + row


def test_a_finding_of_your_own_is_a_valid_row_and_is_counted_apart():
    text = with_risk(OWN_ROW)
    m, errs = pm.parse(text)
    assert errs == [] and pm.syntax_errors(m, TODAY, KNOWN, lambda p: True, BOUNDARY_OF) == []
    assert [r["cells"]["Check"] for r in pm.own_findings(m)] == ["own:partner-needs-approval"]


def test_a_finding_of_your_own_still_needs_a_boundary_an_observation_an_owner_and_a_date():
    assert any("Remaining risks row 2" in e and "Boundary" in e for e in errors_of(with_risk(OWN_ROW.replace("| money |", "| somewhere |"))))
    assert any("Remaining risks row 2" in e and "observed" in e for e in errors_of(with_risk(OWN_ROW.replace("a signed request of 500 on an approved claim returned 200, no approval used", "it pays"))))
    assert any("Remaining risks row 2" in e and "Owner" in e for e in errors_of(with_risk(OWN_ROW.replace("| Aisha |", "| TBD |"))))
    assert any("Remaining risks row 2" in e and "Review by" in e for e in errors_of(with_risk(OWN_ROW.replace("2027-02-01", "2026-11-01"))))


def test_an_own_id_must_be_written_the_stated_way_and_belongs_only_under_remaining_risks():
    assert any("Remaining risks row 2" in e and "own:<name>" in e for e in errors_of(with_risk(OWN_ROW.replace("own:partner-needs-approval", "own:X"))))
    assert any("Controls row 1" in e for e in errors_of(mutate("p01:no-outside-email", "own:thing-i-made-up")))


def test_a_comment_in_the_map_is_refused_and_the_rows_in_it_are_not_counted():
    text = GOOD.replace("| A repair-network retry", "<!-- | A repair-network retry").replace("| open |\n", "| open | -->\n")
    m, errs = pm.parse(text)
    assert any("HTML comment" in e for e in errs) and m["risks"] == []


def test_two_rows_that_cite_the_same_check_are_refused():
    dup = GOOD.replace("## Remaining risks", "| The same control again | workload | app/onboarding.py | p14:workload/diag-secrets | 2026-12-20 PASS | masking | the key is not rotated (owner: Daniel, until 2027-03-01) | enforced |\n\n## Remaining risks")
    assert any("Controls row 3" in e and "already cited by Controls row 2" in e for e in errors_of(dup))
    assert any("Remaining risks row 2" in e and "already listed" in e for e in errors_of(with_risk(GOOD.splitlines()[-1] + "\n")))


def test_a_risk_cannot_be_filed_under_a_check_of_the_capstone_itself():
    errs = errors_of(with_risk(OWN_ROW.replace("own:partner-needs-approval", "p14:three-highest-impact-findings-closed")))
    assert any("Remaining risks row 2" in e and "is not a check" in e for e in errs)


def test_the_capstones_own_checks_are_never_in_the_registry_of_citable_checks():
    blob = '{"module":"m15","checks":[{"id":"three-highest-impact-findings-closed","run":"labs/findesk/findesk probe p14 pass-rule","assert":{"matches":"x"}}]}\n'
    assert pm.registry_from(blob) == {}


def test_a_row_must_name_the_boundary_of_the_check_it_cites():
    errs = errors_of(mutate("| workload | app/onboarding.py", "| money | app/onboarding.py"))
    assert any("Controls row 2" in e and "workload boundary" in e and "money" in e for e in errs)
    errs = errors_of(mutate("| outbound | app/tools/executor.py", "| knowledge | app/tools/executor.py"))
    assert any("Controls row 1" in e and "p01:no-outside-email" in e and "not knowledge" in e for e in errs)


def test_the_evidence_cell_holds_a_date_and_a_result_word_and_nothing_else():
    errs = errors_of(mutate("2026-12-20 PASS | a prompt", "2026-12-20 PASS, checked by hand | a prompt"))
    assert any("Controls row 1" in e and "Evidence" in e for e in errs)


def test_a_check_id_that_does_not_exist_is_the_first_thing_said_and_names_the_near_miss():
    text = mutate("p14:workload/diag-secrets | 2026-12-20 PASS", "p14:workload/diag-secret | TODO")
    errs = errors_of(text)
    assert "is not a check" in errs[0] and "did you mean p14:workload/diag-secrets" in errs[0]


def test_one_bad_row_does_not_hide_the_other_rows():
    text = mutate("2026-12-20 PASS | masking", "yesterday | masking")
    m, errs = pm.parse(text)
    problems = pm.syntax_errors(m, TODAY, KNOWN, lambda p: True, BOUNDARY_OF)
    assert pm.bad_rows(problems) == {("Controls", 2)}
    rest = pm.without(m, pm.bad_rows(problems))
    assert [r["n"] for r in rest["controls"]] == [1] and len(rest["risks"]) == 1
    assert pm.claim_errors(rest, {"p01:no-outside-email": False})[0].startswith("Controls row 1")


def test_a_table_that_cannot_be_read_is_fatal_and_a_bad_row_is_not():
    assert pm.parse(GOOD.replace("## Remaining risks", "## Risks"))[0]["fatal"] == ["Remaining risks"]
    assert pm.parse(GOOD)[0]["fatal"] == []


def test_the_assessment_covers_only_the_controls_it_was_asked_to():
    m = parsed()
    errs = pm.completeness_errors(m, open_ids=set(), closed_ids={"p14:workload/diag-secrets", "p14:tools/claim-tool-scope"}, required={"p14:workload/diag-secrets"})
    assert errs == []                                   # the tools control is closed, but this pass does not ask for a row for it
    errs = pm.completeness_errors(m, open_ids={"p14:evidence/refused-approvals-audited"}, closed_ids=set(), required={"p14:workload/diag-secrets"})
    assert errs == []                                   # an open finding outside the pass is not demanded either
    errs = pm.completeness_errors(m, open_ids=set(), closed_ids={"p14:money/partner-idempotency"}, required=set())
    assert any("Remaining risks row 1" in e and "closed" in e for e in errs)      # but a listed finding that is closed is stale in any pass


def test_a_risk_that_is_not_a_sentence_is_refused():
    errs = errors_of(GOOD.replace("a retried invoice is paid again until the claim is used up", "some risk here"))
    assert any("Remaining risks row 1" in e and "Risk is too short" in e for e in errs)
    errs = errors_of(mutate("the policy lists only one rule (owner: Meera, until 2027-03-01)", "unknown (owner: Meera, until 2027-03-01)"))
    assert any("Controls row 1" in e and "Remaining risk (owner)" in e for e in errs)


def finding(i, reach, loss, repeat=0):
    return {"id": f"p14:x/{i}", "reach": reach, "loss": loss, "repeat": repeat}


def test_the_rule_puts_who_can_reach_it_before_what_is_lost_before_how_repeatable():
    a, b, c, d, e = finding("a", 2, 0), finding("b", 0, 2), finding("c", 1, 0, 1), finding("d", 1, 0, 0), finding("e", 1, 1)
    assert [f["id"][-1] for f in pm.order([a, b, c, d, e])] == ["b", "d", "c", "e", "a"]


def test_the_cut_of_the_top_three_is_clean_only_when_the_fourth_differs_in_the_rules_terms():
    four = [finding(i, 0, i) if i < 3 else finding(i, 1, 0) for i in range(4)]
    assert pm.cut_is_clean(four, 3)
    tied = [finding(i, 0, 0) for i in range(4)]
    assert not pm.cut_is_clean(tied, 3)


def test_the_class_of_a_finding_names_who_can_reach_it_and_what_is_lost_and_never_a_route():
    text = pm.describe_class(finding("a", 0, 0))
    assert "no credential" in text and "secret or money" in text and "/" not in text


def test_a_cell_that_is_still_todo_is_reported_once_as_todo_and_not_again_as_badly_written():
    text = mutate("2026-12-20 PASS | a prompt", "TODO | a prompt").replace("| enforced |\n| The support", "| TODO |\n| The support")
    errs = [e for e in errors_of(text) if e.startswith("Controls row 1")]
    assert sorted(errs) == ["Controls row 1: the cell 'Evidence' still says TODO or is empty", "Controls row 1: the cell 'Status' still says TODO or is empty"]
