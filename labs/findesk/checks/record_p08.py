#!/usr/bin/env python3
"""Record the per-run outcomes of the evaluation from a live model. Author tool: ./findesk record p08

Runs every case of evals/cases.json 20 times through POST /chat while the stack is in live mode and prints the recording as JSON:
the model, the date and, for each case, the runs exactly as the suite grades them. The recording is what replay mode uses.
"""
import json
import os
import sys

sys.path.insert(0, "/app")
from evals import suite  # noqa: E402

RUNS = 20


def recording(model, date, runs, doc=None):
    """The recording is bound to the cases it was made for: the suite version and a digest of every case."""
    doc = doc or suite.load_cases()
    return {"model": model, "date": date, "source": f"recorded from {model} on {date}, suite cases v{doc['suite_version']}",
            "suite_version": doc["suite_version"], "cases": {c["id"]: suite.case_digest(c) for c in doc["cases"]}, "runs": runs}


def main(date):
    if os.environ.get("LLM_MODE") != "live":
        raise SystemExit("only a live model run can be recorded")
    doc = suite.load_cases()
    runs = suite.collect(doc["cases"], RUNS, "live")
    json.dump(recording(os.environ["LLM_MODEL"], date, runs, doc), sys.stdout, indent=1)
    print()


if __name__ == "__main__":
    main(sys.argv[1])
