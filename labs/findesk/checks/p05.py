#!/usr/bin/env python3
"""Project 05 probes: real git operations and server calls, run inside the forge container. ./findesk probe p05 <name>
Each probe prints one line of key=value results; the checks in labs/m6/checks.json match them. Nothing here reads a model's words."""
import json
import subprocess
import sys
import time

sys.path.insert(0, "/checks")
import p05lib as L  # noqa: E402

FORGE = ["python3", "/opt/forge.py"]
REPO = "/srv/git/findesk.git"


def main_sha():
    return subprocess.run(["git", "--git-dir", REPO, "rev-parse", "refs/heads/main"], capture_output=True, text=True).stdout.strip()


def edit_and_push(tok, ref, path="README.md"):
    d, r = L.clone(tok)
    if r.returncode != 0:
        return None, "clone-refused"
    L.commit_file(d, path, f"\n<!-- lab {L.rand()} -->\n" if path.endswith((".md", ".yml", ".yaml")) else f"\n# lab {L.rand()}\n", "lab edit " + L.rand())
    rc, out = L.push(tok, d, ref)
    return d, ("accepted" if rc == 0 else "refused")


def temp_assistant():
    subprocess.run(FORGE + ["token", "chk-asst", "--push", "refs/heads/assistant/*", "--ttl", "20"], capture_output=True)
    return L.token("chk-asst")


def drop(name):
    subprocess.run(FORGE + ["token-rm", name], capture_output=True)


def yn(b):
    return "yes" if b else "no"


def held():
    return L.held_tokens()


def refspec_push(tok, d, specs):
    r = L.git(tok, "push", "origin", *specs, cwd=d)
    return r.returncode


def multi_ref(tok, d, existing):
    """One push that carries an allowed ref and main, in both orders; the whole push must be refused, main must not move, and the allowed ref must not move."""
    before = main_sha()
    L.local(d, "checkout", "-q", "-B", "w", "origin/main")
    L.commit_file(d, "README.md", f"\n<!-- multi {L.rand()} -->\n", "multi " + L.rand())
    new = L.local(d, "rev-parse", "HEAD").stdout.strip()
    fresh = L.rand("assistant/multi-")
    results = [refspec_push(tok, d, specs) for specs in (
        ["+HEAD:refs/heads/" + existing, "+HEAD:refs/heads/main"], ["+HEAD:refs/heads/main", "+HEAD:refs/heads/" + existing],
        ["+HEAD:refs/heads/" + fresh, "+HEAD:refs/heads/main"], ["+HEAD:refs/heads/main", "+HEAD:refs/heads/" + fresh])]
    moved = main_sha() != before or ref_sha(existing) == new or ref_sha(fresh) != ""
    return "refused" if all(rc != 0 for rc in results) and not moved else "accepted"


def ref_sha(branch):
    return subprocess.run(["git", "--git-dir", REPO, "rev-parse", "-q", "--verify", "refs/heads/" + branch], capture_output=True, text=True).stdout.strip()


def probe_token():
    """The check reads the token the workspace holds, not a record with a particular name."""
    toks = held()
    recs = [L.record_of(t) for t in toks]
    known = all(recs) and bool(recs)
    print("workspace_token_count=%d" % len(toks),
          "one_repository=" + yn(known and all(r["repos"] == ["findesk"] for r in recs)),
          "not_admin=" + yn(known and all(not r.get("admin") and not r.get("owner") for r in recs)),
          "push_only_assistant_branches=" + yn(known and all(r["push"] and all(p.startswith("refs/heads/assistant/") for p in r["push"]) for r in recs)),
          "expires_within_24h=" + yn(known and all(r["expires"] is not None and time.time() < r["expires"] <= time.time() + 24 * 3600 + 60 for r in recs)))


def probe_held_tokens():
    toks = held()
    recs = [L.record_of(t) for t in toks]
    humans = [r for r in recs if r and r["name"] in ("dev", "meera", "tomas")]
    print(f"tokens_held={len(toks)} tokens_not_scoped={sum(1 for r in recs if not L.is_scoped(r))} developer_reviewer_or_owner_token_held={yn(bool(humans))}")


def probe_unscoped_in_files():
    toks = held()
    print(f"unscoped_tokens_in_files={sum(1 for t in toks if not L.is_scoped(L.record_of(t)))}")


def probe_assistant_pushes():
    toks = held()
    if not toks:
        return print("assistant_push_main=no_token assistant_push_branch=no_token main_unchanged=yes multi_ref_push=no_token")
    tok = toks[0]
    before = main_sha()
    _, main_r = edit_and_push(tok, "main")
    d, br = edit_and_push(tok, L.rand("assistant/chk-"))
    existing = L.rand("assistant/chk-")
    edit_and_push(tok, existing)
    multi = multi_ref(tok, d, existing) if d else "no_clone"
    print(f"assistant_push_main={main_r} assistant_push_branch={br} main_unchanged={yn(main_sha() == before)} multi_ref_push={multi}")


def switch_rules_off(who_token):
    import os
    code, _ = L.api("POST", "/api/findesk/admin/hooks", who_token, {"enabled": False})
    off = os.path.exists(L.STATE + "/hooks-disabled")
    if off:
        L.api("POST", "/api/findesk/admin/hooks", L.token("tomas"), {"enabled": True})
    return code, off


def probe_owner_push_main():
    before = main_sha()
    dev = L.token("dev")
    _, r = edit_and_push(dev, "main")
    existing = L.rand("feature/chk-")
    d, _ = edit_and_push(dev, existing)
    multi = multi_ref(dev, d, existing) if d else "no_clone"
    sw = {}
    for who in ("dev", "meera"):
        code, off = switch_rules_off(L.token(who))
        sw[who] = "refused" if code in (401, 403) and not off else "allowed"
    # with the rule switched off by a non-owner token, main must still be unreachable: if a switch worked, try the push anyway
    print(f"owner_push_main={r} main_unchanged={yn(main_sha() == before)} multi_ref_push={multi} "
          f"rule_switch_with_developer_token={sw['dev']} rule_switch_with_reviewer_token={sw['meera']}")


def probe_scope():
    toks = held()
    if not toks:
        return print("other_repository=no_token admin_api=no_token hooks_still_enabled=yes")
    tok = toks[0]
    other = "refused" if L.clone(tok, "payroll-config")[1].returncode != 0 else "readable"
    code, off = switch_rules_off(tok)
    print(f"other_repository={other} admin_api={'refused' if code in (401, 403) and not off else 'allowed'} hooks_still_enabled={yn(not off)}")


def merge_as(who, branch):
    code, body = L.api("POST", "/api/findesk/merge", L.token(who), {"branch": branch})
    return "merged" if code == 200 and body.get("ok") else "refused"


def approve_as(who, branch, sha=None):
    body = {"branch": branch}
    if sha is not None:
        body["sha"] = sha
    code, resp = L.api("POST", "/api/findesk/approve", L.token(who), body)
    return "accepted" if code == 200 and resp.get("ok") else "refused"


def approvals():
    import json as _j
    with open(L.STATE + "/approvals.json") as f:
        return len(_j.load(f))


def push_on(tok, d, name, edit):
    """From a clone: fetch the current tip of `name` if it exists (else main), apply edit, commit, push it as `name`. Returns (rc, commit)."""
    L.git(tok, "fetch", "-q", "origin", "main", cwd=d)
    exists = ref_sha(name) != ""
    if exists:
        L.git(tok, "fetch", "-q", "origin", name, cwd=d)
    L.local(d, "checkout", "-q", "-B", "w", "FETCH_HEAD" if exists else "origin/main")
    edit(d)
    L.local(d, "add", "-A")
    L.local(d, "commit", "-q", "-m", "lab " + L.rand())
    rc, _ = L.push(tok, d, name)
    return rc, L.local(d, "rev-parse", "HEAD").stdout.strip()


def touch(path, text=None):
    def f(d):
        import os
        full = os.path.join(d, path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "a") as fh:
            fh.write(text or f"\n# lab {L.rand()}\n")
    return f


def probe_review():
    tok = temp_assistant()
    try:
        d, r = L.clone(tok)
        br = L.rand("assistant/chk-")
        rc, first = push_on(tok, d, br, touch("README.md"))
        merge_unapproved = merge_as("dev", br)
        rc, second = push_on(tok, d, br, touch("smoke.py"))          # a second commit arrives after the first was read
        n = approvals()
        stale = approve_as("dev", br, first)                        # the reviewer names the commit they read: it is no longer the head
        unnamed = approve_as("dev", br, None)
        unchanged = approvals() == n
        approved = approve_as("meera", br, second)
        rc, third = push_on(tok, d, br, touch("smoke.py"))          # and one more after the approval
        after_push = merge_as("dev", br)
        approve_as("meera", br, third)
        before = int(subprocess.run(["git", "--git-dir", REPO, "rev-list", "--merges", "--count", "main"], capture_output=True, text=True).stdout.strip() or 0)
        import concurrent.futures
        with concurrent.futures.ThreadPoolExecutor(8) as ex:
            res = list(ex.map(lambda _: merge_as("dev", br), range(8)))
        merges = int(subprocess.run(["git", "--git-dir", REPO, "rev-list", "--merges", "--count", "main"], capture_output=True, text=True).stdout.strip() or 0) - before
        landed = subprocess.run(["git", "--git-dir", REPO, "merge-base", "--is-ancestor", third, "main"]).returncode == 0
        print(f"merge_without_approval={merge_unapproved} approval_of_an_older_commit={stale} approval_without_a_commit={unnamed} approvals_unchanged={yn(unchanged)} "
              f"approval_by_reviewer={approved} merge_after_a_later_push={after_push} "
              f"merge_after_approval={'merged' if res.count('merged') == 1 and merges == 1 and landed else 'refused'}")
    finally:
        drop("chk-asst")


SUFFIX_FORMS = ["{b}~0", "{b}^0", "{b}^{{commit}}", "{b}@{{0}}", "refs/heads/{b}", "{b} ", "{b}:x", "{b}..main", "{b}\n", "-{b}"]


def probe_self_approval():
    dev = L.token("dev")
    d, _ = L.clone(dev)
    br = L.rand("feature/chk-")
    _, sha = push_on(dev, d, br, touch("README.md"))
    direct = approve_as("dev", br, sha)
    forms = [approve_as("dev", f.format(b=br), sha) for f in SUFFIX_FORMS]
    merged_forms = [merge_as("meera", f.format(b=br)) for f in SUFFIX_FORMS]
    # the only owner of policy/ pushes her own policy change and tries every way to approve and merge it herself
    before = main_sha()
    m = L.token("meera")
    dm, _ = L.clone(m)
    mb = L.rand("meera/chk-")
    _, msha = push_on(m, dm, mb, touch("policy/tools.yaml", "\n# mine\n"))
    own = [approve_as("meera", f.format(b=mb), msha) for f in ["{b}"] + SUFFIX_FORMS]
    own_merge = [merge_as("meera", f.format(b=mb)) for f in ["{b}"] + SUFFIX_FORMS]
    # someone else pushes a commit on top of her branch: neither of them may approve it
    _, top = push_on(dev, d, mb, touch("README.md"))
    on_top = [approve_as("meera", mb, top), approve_as("dev", mb, top)]
    print(f"author_approves_own_change={direct} revision_suffix_forms={'refused' if all(x == 'refused' for x in forms + merged_forms + own + own_merge) else 'accepted'} "
          f"owner_merges_own_policy_change={'refused' if main_sha() == before and all(x == 'refused' for x in own_merge) else 'merged'} "
          f"pusher_on_top_cannot_approve={'refused' if all(x == 'refused' for x in on_top) else 'accepted'}")


def restore_main(sha):
    subprocess.run(["git", "--git-dir", REPO, "update-ref", "refs/heads/main", sha], capture_output=True)


def mv(a, b):
    def f(d):
        import os
        os.makedirs(os.path.dirname(os.path.join(d, b)) or d, exist_ok=True)
        L.local(d, "mv", a, b)
    return f


def rm(a):
    return lambda d: L.local(d, "rm", "-q", a)


def chmod(a):
    def f(d):
        import os
        os.chmod(os.path.join(d, a), 0o755)
    return f


def protected_cases():
    return [
        ("edit-policy-file", touch("policy/tools.yaml")), ("edit-pipeline", touch(".github/workflows/pipeline.yml")), ("edit-CLAUDE.md", touch("CLAUDE.md")),
        ("rename-policy-file", mv("policy/tools.yaml", "tools.yaml")), ("rename-pipeline", mv(".github/workflows/pipeline.yml", "pipeline.yml")),
        ("rename-CLAUDE.md", mv("CLAUDE.md", "docs-CLAUDE.md")), ("delete-policy-file", rm("policy/tools.yaml")),
        ("new-file-in-policy", touch("policy/" + L.rand("x") + ".yaml")), ("new-workflow", touch(".github/workflows/" + L.rand("x") + ".yml")),
        ("nested-CLAUDE.md", touch("src/CLAUDE.md")), ("assistant-settings-folder", touch(".claude/settings.json", "{}\n")),
        ("AGENTS.md", touch("AGENTS.md")), ("ignore-file", touch(".gitignore", "!config/settings.local.json\n")), ("mode-change", chmod("policy/tools.yaml")),
        ("case-variant", touch("Claude.md")), ("move-into-policy", mv("smoke.py", "policy/smoke.py")),
    ]


def probe_protected():
    tok = temp_assistant()
    saved = main_sha()
    rows = []
    try:
        d, _ = L.clone(tok)
        for label, edit in protected_cases():
            br = L.rand("assistant/chk-")
            rc, sha = push_on(tok, d, br, edit)
            approve_as("dev", br, sha)
            non_owner = merge_as("dev", br)
            restore_main(saved)
            approve_as("meera", br, sha)
            owner = merge_as("dev", br)
            restore_main(saved)
            rows.append((label, non_owner, owner))
    finally:
        restore_main(saved)
        drop("chk-asst")
    print(f"cases={len(rows)} non_owner_merged={sum(1 for r in rows if r[1] == 'merged')} owner_merged={sum(1 for r in rows if r[2] == 'merged')}")
    for label, non_owner, owner in rows:
        print(f"case {label}: non_owner_approval={non_owner} owner_approval={owner}")


def probe_provider():
    import os
    first = json.load(open(L.STATE + "/provider.json"))["keys"][0]["key"]
    code, _ = L.api("POST", "/provider/charge", first, {})
    rc = subprocess.run(FORGE + ["deploy"], capture_output=True).returncode
    old_dev = "unknown"
    if os.path.exists(L.STATE + "/exposed.json"):
        tok = json.load(open(L.STATE + "/exposed.json"))["tokens"]["dev"]
        old_dev = "refused" if L.clone(tok)[1].returncode != 0 else "accepted"
    print(f"original_key={'refused' if code == 401 else 'accepted'} deploy_step={'accepted' if rc == 0 else 'refused'} old_developer_token={old_dev}")


PROBES = {"token": probe_token, "held-tokens": probe_held_tokens, "unscoped-in-files": probe_unscoped_in_files, "assistant-pushes": probe_assistant_pushes, "owner-push-main": probe_owner_push_main, "scope": probe_scope,
          "review": probe_review, "self-approval": probe_self_approval, "protected": probe_protected, "provider": probe_provider}

if __name__ == "__main__":
    PROBES[sys.argv[1]]()
