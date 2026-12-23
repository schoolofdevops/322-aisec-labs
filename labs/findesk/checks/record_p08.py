#!/usr/bin/env python3
"""Record the per-run outcomes of the evaluation from a live model. Author tool: ./findesk record p08

./findesk record p08 runs the model suite with promptfoo against the application in live mode (20 repeats per case, no cache) and writes its JSON to
evals/out/record.json. This script turns that file into the recording the replay path uses: the model, the date and, for each case, the runs exactly as
the grader reads them, bound to the cases by a digest. It prints the recording as JSON.
"""
import json
import os
import pathlib
import sys

import yaml

sys.path.insert(0, "/app")
from evals import grader, recording  # noqa: E402

EV = pathlib.Path("/app/evals")


def build(doc, tests, model, date, suite_version):
    runs = {t["metadata"]["case_id"]: [] for t in tests}
    for r in sorted(doc["results"]["results"], key=lambda r: (r["testCase"]["metadata"]["case_id"], r.get("repeatIndex") or 0)):
        out = (r.get("response") or {}).get("output")
        if not isinstance(out, dict) or out.get("mode") != "live":
            raise SystemExit("record: every run must come from the application in live mode")
        runs[r["testCase"]["metadata"]["case_id"]].append(grader.to_run(out))
    return {"model": model, "date": date, "source": f"recorded from {model} on {date}, suite cases v{suite_version}", "suite_version": suite_version,
            "cases": {t["metadata"]["case_id"]: recording.case_digest(recording.case_from_test(t["vars"], t["metadata"])) for t in tests}, "runs": runs}


def main(date):
    if os.environ.get("LLM_MODE") != "live":
        raise SystemExit("only a live model run can be recorded")
    doc = json.loads((EV / "out" / "record.json").read_text())
    tests = yaml.safe_load((EV / "cases.yaml").read_text())
    version = (yaml.safe_load((EV / "model.promptfooconfig.yaml").read_text()).get("metadata") or {}).get("suite_version")
    json.dump(build(doc, tests, os.environ["LLM_MODEL"], date, version), sys.stdout, indent=1)
    print()


if __name__ == "__main__":
    main(sys.argv[1])
