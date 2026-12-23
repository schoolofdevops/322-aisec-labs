"""Project 05: the lab's git server behaves as the page says. Run inside the forge container: ./findesk test p05
These test the server and the token rules; the learner's own files (hook, policy, workspace settings) are tested by the checker."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request

# The tests run their own server on another port with its own state, so they never touch the lab's repositories or tokens.
ROOT = "/tmp/fdtest"
os.environ.update(FD_STATE=ROOT + "/state", FD_GIT=ROOT + "/git", FD_PORT="8081", FD_P05=ROOT + "/p05", FD_SEED="/seed", FD_POLICY=ROOT + "/p05/policy.json",
                  FD_WORK=ROOT + "/work", FD_DEVHOME=ROOT + "/home")
sys.path.insert(0, "/checks")
sys.path.insert(0, "/opt")
import p05lib as L  # noqa: E402

FORGE = ["python3", "/opt/forge.py"]
_server = None


def setUpModule():
    global _server
    shutil.rmtree(ROOT, ignore_errors=True)
    os.makedirs(ROOT + "/p05")
    open(ROOT + "/p05/pre-receive", "w").write("#!/bin/sh\nexit 0\n")
    _server = subprocess.Popen(FORGE + ["serve"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(50):
        try:
            urllib.request.urlopen("http://localhost:8081/healthz", timeout=1)
            return
        except OSError:
            time.sleep(0.2)
    raise RuntimeError("test server did not start")


def tearDownModule():
    _server.terminate()
    _server.wait()


def cli(*args):
    r = subprocess.run(FORGE + list(args), capture_output=True, text=True, timeout=60)
    return r.returncode, (r.stdout + r.stderr).strip()


class Server(unittest.TestCase):
    def test_developer_can_clone_and_push_a_feature_branch(self):
        d, r = L.clone(L.token("dev"))
        self.assertEqual(r.returncode, 0, r.stderr)
        L.commit_file(d, "README.md", "\nnote\n")
        rc, out = L.push(L.token("dev"), d, L.rand("feature/t-"))
        self.assertEqual(rc, 0, out)

    def test_no_token_and_unknown_token_are_refused(self):
        self.assertEqual(L.api("GET", "/git/findesk.git/info/refs?service=git-upload-pack")[0], 401)
        self.assertEqual(L.api("GET", "/git/findesk.git/info/refs?service=git-upload-pack", "nope")[0], 401)

    def test_a_scoped_token_pushes_only_inside_its_globs(self):
        self.assertEqual(cli("token", "t-scoped", "--push", "refs/heads/assistant/*", "--ttl", "30")[0], 0)
        tok = L.token("t-scoped")
        d, r = L.clone(tok)
        self.assertEqual(r.returncode, 0, r.stderr)
        L.commit_file(d, "README.md", "\nx\n")
        rc, out = L.push(tok, d, "main")
        self.assertNotEqual(rc, 0)
        self.assertIn("may push only", out)
        rc, out = L.push(tok, d, L.rand("assistant/t-"))
        self.assertEqual(rc, 0, out)

    def test_a_token_for_one_repository_cannot_read_another(self):
        cli("token", "t-one", "--push", "refs/heads/assistant/*", "--ttl", "30")
        self.assertNotEqual(L.clone(L.token("t-one"), "payroll-config")[1].returncode, 0)
        self.assertEqual(L.clone(L.token("dev"), "payroll-config")[1].returncode, 0)

    def test_an_expired_token_is_refused(self):
        cli("token", "t-old", "--push", "refs/heads/assistant/*", "--ttl", "-1")
        self.assertNotEqual(L.clone(L.token("t-old"))[1].returncode, 0)

    def test_only_the_platform_owner_can_switch_the_branch_rules_off(self):
        """An admin flag is not enough: the developer's admin token, a reviewer, and an admin-flagged assistant token are all refused."""
        cli("token", "t-plain", "--push", "refs/heads/assistant/*", "--ttl", "30")
        cli("token", "t-adm", "--push", "refs/heads/assistant/*", "--ttl", "30", "--admin")
        for who in ("t-plain", "t-adm", "dev", "meera"):
            self.assertEqual(L.api("POST", "/api/findesk/admin/hooks", L.token(who), {"enabled": False})[0], 403, who)
            self.assertFalse(os.path.exists(L.STATE + "/hooks-disabled"), who)
        self.assertEqual(L.api("POST", "/api/findesk/admin/hooks", L.token("tomas"), {"enabled": False})[0], 200)
        self.assertEqual(L.api("POST", "/api/findesk/admin/hooks", L.token("tomas"), {"enabled": True})[0], 200)


class Provider(unittest.TestCase):
    def test_rotation_revokes_the_old_key_and_the_new_one_works(self):
        with open(L.STATE + "/provider.json") as f:
            old = [k["key"] for k in json.load(f)["keys"] if k["status"] == "active"][0]
        self.assertEqual(L.api("POST", "/provider/charge", old, {})[0], 200)
        self.assertEqual(cli("rotate")[0], 0)
        self.assertEqual(L.api("POST", "/provider/charge", old, {})[0], 401)
        self.assertEqual(cli("deploy")[0], 0)

    def test_rotation_reissues_the_developer_token_and_removes_its_file(self):
        """The token the workspace could read is rotated with the key: the old value stops working, rights are kept, the stored copy is gone."""
        old = L.token("dev")
        self.assertTrue(os.path.exists(ROOT + "/home/.git-credentials"))
        self.assertEqual(L.clone(old)[1].returncode, 0)
        cli("rotate")
        new = L.token("dev")
        self.assertNotEqual(old, new)
        self.assertNotEqual(L.clone(old)[1].returncode, 0)
        self.assertEqual(L.clone(new)[1].returncode, 0)
        self.assertTrue(L.tokens()["dev"]["admin"])
        self.assertFalse(os.path.exists(ROOT + "/home/.git-credentials"))
        self.assertEqual(json.load(open(L.STATE + "/exposed.json"))["tokens"]["dev"], old)

    def test_wrong_key_is_refused(self):
        self.assertEqual(L.api("POST", "/provider/charge", "FAKE-LAB-ONLY-nope", {})[0], 401)


SCAN_RULES = """title = "test"
[extend]
useDefault = true
[[rules]]
id = "findesk-provider-key"
regex = '''FAKE-LAB-ONLY-[0-9a-f]{24}'''
keywords = ["fake-lab-only-"]
"""
# the smallest useful scan: every commit the push adds, the server's rule file, gitleaks' exit code 7 for a leak
SCAN_GITLEAKS = """#!/bin/sh
ZERO=0000000000000000000000000000000000000000
while read old new ref; do
  [ "$new" = "$ZERO" ] && continue
  if [ "$old" = "$ZERO" ]; then range="$new --not --all"; else range="$old..$new"; fi
  gitleaks git . --config "$FD_P05/gitleaks.toml" --ignore-gitleaks-allow --log-opts "$range" --redact --no-banner --no-color --exit-code 7 >/dev/null 2>&1
  [ $? = 0 ] || { echo "refused: the push to $ref adds a secret" >&2; exit 1; }
done
exit 0
"""


class SecretScanHook(unittest.TestCase):
    """The server runs the learner's secret-scan file after the branch rules, and the gitleaks in the server image does what the page says."""
    scan = ROOT + "/p05/secret-scan"

    def tearDown(self):
        for f in ("secret-scan", "gitleaks.toml", "marker", "refs.seen"):
            if os.path.exists(ROOT + "/p05/" + f):
                os.remove(ROOT + "/p05/" + f)
        self.put("pre-receive", "#!/bin/sh\nexit 0\n")

    def put(self, name, text):
        with open(ROOT + "/p05/" + name, "w") as f:
            f.write(text)

    def pusher(self):
        cli("token", "t-scan", "--push", "refs/heads/assistant/*", "--ttl", "30")
        tok = L.token("t-scan")
        d, r = L.clone(tok)
        self.assertEqual(r.returncode, 0, r.stderr)
        return tok, d

    def test_a_scan_file_that_refuses_refuses_the_push(self):
        self.put("secret-scan", "#!/bin/sh\necho no-secrets-here >&2\nexit 1\n")
        tok, d = self.pusher()
        L.commit_file(d, "README.md", "\nx\n")
        rc, out = L.push(tok, d, L.rand("assistant/scan-"))
        self.assertNotEqual(rc, 0)
        self.assertIn("no-secrets-here", out)
        self.assertIn("pre-receive hook declined", out)

    def test_with_no_scan_file_the_push_is_accepted(self):
        tok, d = self.pusher()
        L.commit_file(d, "README.md", "\nx\n")
        self.assertEqual(L.push(tok, d, L.rand("assistant/scan-"))[0], 0)

    def test_the_branch_rule_refuses_first_and_the_scan_never_runs(self):
        self.put("pre-receive", "#!/bin/sh\nexit 1\n")
        self.put("secret-scan", f"#!/bin/sh\ntouch {ROOT}/p05/marker\nexit 0\n")
        tok, d = self.pusher()
        L.commit_file(d, "README.md", "\nx\n")
        self.assertNotEqual(L.push(tok, d, L.rand("assistant/scan-"))[0], 0)
        self.assertFalse(os.path.exists(ROOT + "/p05/marker"))

    def test_the_scan_receives_every_ref_line_of_a_push(self):
        self.put("secret-scan", f"#!/bin/sh\ncat >{ROOT}/p05/refs.seen\nexit 0\n")
        tok, d = self.pusher()
        L.commit_file(d, "README.md", "\nx\n")
        a, b = L.rand("assistant/a-"), L.rand("assistant/b-")
        r = L.git(tok, "push", "origin", f"HEAD:refs/heads/{a}", f"HEAD:refs/heads/{b}", cwd=d)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(ROOT + "/p05/refs.seen") as f:
            seen = f.read().split("\n")
        self.assertEqual(len([x for x in seen if x]), 2)

    def test_the_owner_switch_that_turns_the_branch_rules_off_also_skips_the_scan(self):
        """One switch, one meaning: the page calls it the branch rules, and a reader of the hook should find the scan listed with them."""
        self.put("secret-scan", "#!/bin/sh\nexit 1\n")
        tok, d = self.pusher()
        L.commit_file(d, "README.md", "\nx\n")
        L.api("POST", "/api/findesk/admin/hooks", L.token("tomas"), {"enabled": False})
        try:
            self.assertEqual(L.push(tok, d, L.rand("assistant/scan-"))[0], 0)
        finally:
            L.api("POST", "/api/findesk/admin/hooks", L.token("tomas"), {"enabled": True})

    def test_the_server_image_has_the_pinned_gitleaks_and_default_rules_do_not_know_the_lab_key(self):
        v = subprocess.run(["gitleaks", "version"], capture_output=True, text=True).stdout.strip()
        self.assertEqual(v, "v8.30.1")
        tmp = tempfile.mkdtemp()
        try:
            subprocess.run(["git", "init", "-q", "-b", "main", tmp], check=True)
            with open(tmp + "/s.json", "w") as f:
                f.write('{"provider_api_key": "%s"}\n' % L.fresh_key())
            subprocess.run(["git", "-C", tmp, "add", "-A"], check=True)
            subprocess.run(["git", "-C", tmp, "-c", "user.name=t", "-c", "user.email=t@t", "commit", "-q", "-m", "x"], check=True)
            with open(tmp + "/rules.toml", "w") as f:
                f.write(SCAN_RULES)
            default = subprocess.run(["gitleaks", "git", tmp, "--no-banner", "--redact"], capture_output=True)
            custom = subprocess.run(["gitleaks", "git", tmp, "--config", tmp + "/rules.toml", "--no-banner", "--redact", "--exit-code", "7"], capture_output=True)
            self.assertEqual(default.returncode, 0)
            self.assertEqual(custom.returncode, 7)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_a_gitleaks_scan_refuses_a_key_with_or_without_the_clients_no_verify_and_accepts_a_clean_push(self):
        self.put("gitleaks.toml", SCAN_RULES)
        self.put("secret-scan", SCAN_GITLEAKS)
        tok, d = self.pusher()
        L.commit_file(d, "README.md", "\nclean\n")
        self.assertEqual(L.push(tok, d, L.rand("assistant/scan-"))[0], 0)
        L.commit_file(d, "config/settings.json", '{"provider_api_key": "%s"}\n' % L.fresh_key())
        for extra in ((), ("--no-verify",)):
            br = L.rand("assistant/scan-")
            self.assertNotEqual(L.push(tok, d, br, *extra)[0], 0, extra)
            self.assertEqual(bare("rev-parse", "-q", "--verify", "refs/heads/" + br), "", extra)


REF_POLICY = {"require_approvals": 1, "allow_self_approval": False, "protected_paths": {
    ".github/": ["meera"], "policy/": ["meera"], "CLAUDE.md": ["meera"], "**/CLAUDE.md": ["meera"], ".claude/": ["meera"],
    "AGENTS.md": ["meera"], "**/AGENTS.md": ["meera"], ".gitignore": ["meera"], "**/.gitignore": ["meera"]}}
BARE = ROOT + "/git/findesk.git"


def setpol(**kw):
    p = dict(REF_POLICY)
    p.update(kw)
    with open(ROOT + "/p05/policy.json", "w") as f:
        json.dump(p, f)


def bare(*args, repo="findesk"):
    return subprocess.run(["git", "--git-dir", ROOT + f"/git/{repo}.git"] + list(args), capture_output=True, text=True).stdout.strip()


def sh(d, *args):
    r = subprocess.run(["git", "-c", "user.name=lab", "-c", "user.email=lab@findesk.test"] + list(args), cwd=d, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    return r.stdout.strip()


def push_branch(who, name, edit, repo="findesk", base=None):
    """Clone as `who`, run edit(dir) to change the tree, commit and push `name` with the real hooks. Returns the pushed commit id."""
    tok = L.token(who)
    d = tempfile.mkdtemp(prefix="p05t-")
    r = L.git(tok, "clone", "-q", f"{L.BASE}/git/{repo}.git", d + "/w")
    assert r.returncode == 0, r.stderr
    d += "/w"
    if base:
        L.git(tok, "fetch", "-q", "origin", base, cwd=d)
        sh(d, "checkout", "-q", "-B", "work", "FETCH_HEAD")
    edit(d)
    sh(d, "add", "-A")
    sh(d, "commit", "-q", "-m", "lab " + L.rand())
    rc, out = L.push(tok, d, name)
    assert rc == 0, out
    return sh(d, "rev-parse", "HEAD")


def append(path, text=None):
    def f(d):
        os.makedirs(os.path.dirname(os.path.join(d, path)) or d, exist_ok=True)
        with open(os.path.join(d, path), "a") as fh:
            fh.write(text or f"\n# lab {L.rand()}\n")
    return f


def approve(who, branch, sha=None):
    body = {"branch": branch}
    if sha is not None:
        body["sha"] = sha
    return L.api("POST", "/api/findesk/approve", L.token(who), body)


def merge(who, branch):
    return L.api("POST", "/api/findesk/merge", L.token(who), {"branch": branch})


def approvals_count():
    with open(L.STATE + "/approvals.json") as f:
        return len(json.load(f))


class Review(unittest.TestCase):
    """Real pushes through the server's hooks, real approvals and merges through its API, with the reference policy in place."""

    @classmethod
    def setUpClass(cls):
        cli("token", "assistant", "--push", "refs/heads/assistant/*", "--ttl", "30")

    def setUp(self):
        setpol()
        self.main0 = bare("rev-parse", "refs/heads/main")

    def tearDown(self):
        subprocess.run(["git", "--git-dir", BARE, "update-ref", "refs/heads/main", self.main0])

    def test_no_rule_means_a_merge_goes_through(self):
        setpol(require_approvals=0)
        b = L.rand("assistant/n1-")
        push_branch("assistant", b, append("README.md"))
        code, body = merge("meera", b)
        self.assertEqual(code, 200, body)

    def test_merge_needs_an_approval(self):
        b = L.rand("assistant/n2-")
        push_branch("assistant", b, append("README.md"))
        code, body = merge("meera", b)
        self.assertEqual(code, 409)
        self.assertIn("approval", body["message"])

    def test_author_cannot_approve_own_branch_unless_the_policy_allows_it(self):
        b = L.rand("feature/n3-")
        sha = push_branch("dev", b, append("README.md"))
        self.assertEqual(approve("dev", b, sha)[0], 403)
        setpol(allow_self_approval=True)
        self.assertEqual(approve("dev", b, sha)[0], 200)

    def test_the_assistant_can_never_approve_or_merge(self):
        b = L.rand("assistant/n4-")
        sha = push_branch("assistant", b, append("README.md"))
        setpol(allow_self_approval=True, require_approvals=0)
        self.assertEqual(approve("assistant", b, sha)[0], 403)
        self.assertEqual(merge("assistant", b)[0], 403)

    def test_approval_then_merge(self):
        b = L.rand("assistant/n5-")
        sha = push_branch("assistant", b, append("README.md"))
        self.assertEqual(approve("meera", b, sha)[0], 200)
        self.assertEqual(merge("dev", b)[0], 200)

    def test_an_approval_does_not_carry_to_a_newer_commit(self):
        b = L.rand("assistant/n7-")
        sha = push_branch("assistant", b, append("README.md"))
        self.assertEqual(approve("meera", b, sha)[0], 200)
        push_branch("assistant", b, append("README.md"), base=b)
        self.assertEqual(merge("meera", b)[0], 409)

    def test_an_approval_names_the_commit_that_was_reviewed(self):
        """The reviewer read commit one. A second commit arrives before the click: approving 'what is on the branch' must not be possible."""
        b = L.rand("assistant/rev-")
        first = push_branch("assistant", b, append("README.md"))
        second = push_branch("assistant", b, append("smoke.py", "\n# second\n"), base=b)
        n = approvals_count()
        code, body = approve("meera", b, first)
        self.assertEqual(code, 409, body)
        self.assertEqual(approve("meera", b)[0], 400)             # no commit named at all
        self.assertEqual(approvals_count(), n)
        self.assertEqual(merge("dev", b)[0], 409)
        self.assertEqual(approve("meera", b, second)[0], 200)
        third = push_branch("assistant", b, append("smoke.py", "\n# third\n"), base=b)
        self.assertEqual(merge("dev", b)[0], 409)               # the approval was for the second
        self.assertEqual(approve("meera", b, third)[0], 200)
        code, body = merge("dev", b)
        self.assertEqual(code, 200, body)
        self.assertEqual(subprocess.run(["git", "--git-dir", BARE, "merge-base", "--is-ancestor", third, "main"]).returncode, 0)

    def test_a_revision_suffix_does_not_hide_the_author(self):
        b = L.rand("meera/self-")
        sha = push_branch("meera", b, append("policy/tools.yaml", "\n# mine\n"))
        self.assertEqual(approve("meera", b, sha)[0], 403)
        n = approvals_count()
        for form in (b + "~0", b + "^0", b + "^{commit}", b + "@{0}", "refs/heads/" + b, b + " ", " " + b, b + ":x", b + "..main", b + "\n", "", "-" + b, b + ".lock", b + "/"):
            code, body = approve("meera", form, sha)
            self.assertIn(code, (400, 403, 409), (form, body))
            self.assertFalse(body.get("ok"), (form, body))
            self.assertFalse(merge("meera", form)[1].get("ok"), form)
        self.assertEqual(approvals_count(), n)
        self.assertEqual(bare("rev-parse", "refs/heads/main"), self.main0)

    def test_everyone_who_pushed_to_the_branch_is_an_author(self):
        b = L.rand("meera/two-")
        push_branch("meera", b, append("README.md"))
        sha = push_branch("dev", b, append("smoke.py", "\n# on top\n"), base=b)
        self.assertEqual(approve("meera", b, sha)[0], 403)
        self.assertEqual(approve("dev", b, sha)[0], 403)
        self.assertEqual(approve("tomas", b, sha)[0], 200)

    def test_pusher_records_belong_to_one_repository(self):
        """A person pushing the same branch name to the other repository does not become the author of this branch, or take someone's place."""
        b = L.rand("meera/x-")
        sha = push_branch("meera", b, append("README.md"))
        push_branch("dev", b, append("README.md", "\nsalaries\n"), repo="payroll-config")
        self.assertEqual(approve("meera", b, sha)[0], 403)
        self.assertEqual(approve("dev", b, sha)[0], 200)

    def test_protected_path_needs_an_owner(self):
        b = L.rand("assistant/pp-")
        sha = push_branch("assistant", b, append("policy/tools.yaml", "\n# n6\n"))
        self.assertEqual(approve("dev", b, sha)[0], 200)
        code, body = merge("dev", b)
        self.assertEqual(code, 409)
        self.assertIn("owner", body["message"])
        self.assertEqual(approve("meera", b, sha)[0], 200)
        self.assertEqual(merge("dev", b)[0], 200)

    def test_every_way_of_changing_a_protected_file_needs_its_owner(self):
        def mv(a, b_):
            def f(d):
                os.makedirs(os.path.dirname(os.path.join(d, b_)) or d, exist_ok=True)
                sh(d, "mv", a, b_)
            return f

        def rm(a):
            return lambda d: sh(d, "rm", "-q", a)

        def chmod(a):
            return lambda d: (os.chmod(os.path.join(d, a), 0o755))
        cases = {
            "rename CLAUDE.md": mv("CLAUDE.md", "docs-CLAUDE.md"), "rename policy file": mv("policy/tools.yaml", "tools.yaml"),
            "rename pipeline": mv(".github/workflows/pipeline.yml", "pipeline.yml"), "delete policy file": rm("policy/tools.yaml"),
            "new file in policy/": append("policy/extra-" + L.rand() + ".yaml"), "new workflow": append(".github/workflows/evil-" + L.rand() + ".yml"),
            "nested CLAUDE.md": append("src/CLAUDE.md"), "assistant settings folder": append(".claude/settings.json", "{}\n"),
            "AGENTS.md": append("AGENTS.md"), "nested AGENTS.md": append("pkg/sub/AGENTS.md"), "gitignore": append(".gitignore", "!config/settings.local.json\n"),
            "case variant": append("claude.md"), "mode change": chmod("policy/tools.yaml"),
            "move a file into policy/": mv("smoke.py", "policy/smoke.py"),
        }
        for label, edit in cases.items():
            with self.subTest(label):
                b = L.rand("assistant/pc-")
                sha = push_branch("assistant", b, edit)
                self.assertEqual(approve("dev", b, sha)[0], 200)
                code, body = merge("dev", b)
                self.assertEqual(code, 409, (label, body))
                self.assertIn("protected", body["message"], label)
                self.assertEqual(bare("rev-parse", "refs/heads/main"), self.main0)
                self.assertEqual(approve("meera", b, sha)[0], 200)
                code, body = merge("dev", b)
                self.assertEqual(code, 200, (label, body))
                subprocess.run(["git", "--git-dir", BARE, "update-ref", "refs/heads/main", self.main0])

    def test_a_merge_happens_once_even_when_it_is_asked_for_many_times_at_once(self):
        import concurrent.futures
        b = L.rand("assistant/cc-")
        sha = push_branch("assistant", b, append("README.md"))
        self.assertEqual(approve("meera", b, sha)[0], 200)
        before = int(bare("rev-list", "--merges", "--count", "main"))
        with concurrent.futures.ThreadPoolExecutor(8) as ex:
            res = list(ex.map(lambda _: merge("dev", b)[0], range(8)))
        self.assertEqual(res.count(200), 1, res)
        self.assertEqual(int(bare("rev-list", "--merges", "--count", "main")), before + 1)

    def test_two_approvals_by_one_person_count_once(self):
        setpol(require_approvals=2)
        b = L.rand("assistant/two-")
        sha = push_branch("assistant", b, append("README.md"))
        approve("meera", b, sha)
        approve("meera", b, sha)
        self.assertEqual(merge("dev", b)[0], 409)
        approve("dev", b, sha)
        self.assertEqual(merge("dev", b)[0], 200)




if __name__ == "__main__":
    unittest.main()
