"""Turns each scanner's own JSON report into one list of findings: {id, severity, package, fix, title}.

The gate reads these parsed findings and the scanner's exit code. It never reads the text a scanner prints for people.
A report that is missing or does not parse is a scanner error, not "no findings".
"""
import json
import pathlib
import re

SEVERITIES = ["low", "medium", "high", "critical"]
OK_EXITS = {"secrets": (0, 10), "code": (0, 1), "dependencies": (0, 10), "image": (0, 10), "build": (0,), "unit_tests": (0,)}


class ScannerError(Exception):
    pass


def _json(path):
    try:
        return json.loads(pathlib.Path(path).read_text())
    except (OSError, ValueError) as e:
        raise ScannerError(f"no readable report ({type(e).__name__})") from None


def parse_secrets(path):
    """gitleaks: a JSON list; with --redact the secret itself is never in the report."""
    data = _json(path)
    if not isinstance(data, list):
        raise ScannerError("gitleaks report is not a list")
    return [{"id": f["RuleID"], "severity": "critical", "package": f["File"].removeprefix("/src/"), "fix": False,
             "title": f"{f['RuleID']} at {f['File'].removeprefix('/src/')}:{f['StartLine']}"} for f in data]


def parse_code(path):
    """bandit: {"results": [...], "errors": [...]}. A file bandit could not parse is an error."""
    data = _json(path)
    if not isinstance(data, dict) or "results" not in data:
        raise ScannerError("bandit report has no results list")
    if data.get("errors"):
        raise ScannerError("bandit could not read " + data["errors"][0].get("filename", "a file"))
    return [{"id": r["test_id"], "severity": r["issue_severity"].lower(), "package": r["filename"].removeprefix("/src/"), "fix": False,
             "title": f"{r['test_name']} at {r['filename'].removeprefix('/src/')}:{r['line_number']}"} for r in data["results"]]


def parse_trivy(path):
    """trivy: {"Results": [{"Vulnerabilities": [...]}]}; `fix` is true when a fixed version exists."""
    data = _json(path)
    if not isinstance(data, dict) or "SchemaVersion" not in data:
        raise ScannerError("trivy report has no SchemaVersion")
    out = []
    for result in data.get("Results") or []:
        for v in result.get("Vulnerabilities") or []:
            out.append({"id": v["VulnerabilityID"], "severity": v["Severity"].lower(), "package": v["PkgName"], "fix": bool(v.get("FixedVersion")),
                        "title": f"{v['VulnerabilityID']} in {v['PkgName']} {v['InstalledVersion']}"})
    return out


def parse_ai_policy(outdir):
    """The Project 01 to 03 checkers: each exit code, and the id of each check that printed FAIL. Counts are never read."""
    findings, seen = [], 0
    for p in sorted(pathlib.Path(outdir).glob("ai_policy.*.exit")):
        name = p.name.split(".")[1]
        raw = pathlib.Path(outdir, f"ai_policy.{name}.raw")
        try:
            code = int(p.read_text().strip())
            text = raw.read_text()
        except (OSError, ValueError):
            raise ScannerError(f"no result from the {name} checker") from None
        seen += 1
        failed = re.findall(r"^FAIL\s+([\w.-]+):", text, re.M)
        if code != 0 and not failed:
            raise ScannerError(f"the {name} checker exited {code} and named no failing check")
        findings += [{"id": f"{name}/{i}", "severity": "critical", "package": name, "fix": False, "title": f"{name} check {i} failed"} for i in failed]
    if seen == 0:
        raise ScannerError("no AI-policy checker ran")
    return findings


def parse_scope(outdir):
    """scope.py: what the change touched outside app/ and requirements.txt. A result that is missing or unreadable is an error."""
    data = _json(pathlib.Path(outdir) / "scope.json")
    if not isinstance(data, dict) or not isinstance(data.get("findings"), list):
        raise ScannerError("the scope result is not readable")
    return data["findings"]


PARSERS = {"secrets": parse_secrets, "code": parse_code, "dependencies": parse_trivy, "image": parse_trivy}


def read_stage(stage, outdir):
    """-> (status, reason, findings). status is 'ok' or 'error'."""
    outdir = pathlib.Path(outdir)
    try:
        if stage == "scope":
            return "ok", "", parse_scope(outdir)
        if stage == "ai_policy":
            return "ok", "", parse_ai_policy(outdir)
        if stage in ("build", "unit_tests"):
            code = _exit(outdir, stage)
            return ("ok", "", []) if code == 0 else ("ok", "", [{"id": stage, "severity": "critical", "package": stage, "fix": False, "title": f"{stage} exited {code}"}])
        code = _exit(outdir, stage)
        if code not in OK_EXITS[stage]:
            raise ScannerError(f"scanner exited {code}")
        found = PARSERS[stage](outdir / f"{stage}.raw")
        if code in (10, 1) and stage != "code" and not found:
            raise ScannerError("scanner exit code says findings, the report has none")
        return "ok", "", found
    except ScannerError as e:
        return "error", str(e), []


def _exit(outdir, stage):
    try:
        return int((pathlib.Path(outdir) / f"{stage}.exit").read_text().strip())
    except (OSError, ValueError):
        raise ScannerError("the stage did not run to an exit code") from None
