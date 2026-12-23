"""The scanners' results must not depend on the day (Project 11): the vulnerability database is a snapshot pinned by digest and the scanners never update it."""
import pathlib
import re

import pytest

PIPE = pathlib.Path("/pipeline")
RUN = (PIPE / "run.sh").read_text()
SCANNERS = (PIPE / "stages-scanners.sh").read_text() if (PIPE / "stages-scanners.sh").exists() else ""   # the learner copies it in during Part B


def test_the_vulnerability_database_is_pinned_by_digest():
    assert re.search(r"^TRIVY_DB=ghcr\.io/aquasecurity/trivy-db@sha256:[0-9a-f]{64}$", RUN, re.M)


def test_the_database_lives_in_a_volume_named_after_the_snapshot_not_the_shared_floating_one():
    m = re.search(r'^TRIVY_CACHE="-v (fd-pipeline-trivy-[0-9a-f]{12}):/root/\.cache/trivy"$', RUN, re.M)
    assert m, "the cache volume must carry the first 12 hex digits of the pinned digest"
    digest = re.search(r"^TRIVY_DB=.*@sha256:([0-9a-f]{64})$", RUN, re.M).group(1)
    assert m.group(1) == "fd-pipeline-trivy-" + digest[:12]


@pytest.mark.skipif(not SCANNERS, reason="stages-scanners.sh is copied in during Part B")
def test_both_trivy_stages_use_the_snapshot_and_never_update_it():
    for stage in ("stage_dependencies", "stage_image"):
        body = SCANNERS.split(stage + "() {", 1)[1].split("\n}\n", 1)[0]
        assert "--skip-db-update" in body, stage
        assert "ensure_trivy_db" in body, stage


def test_the_snapshot_is_downloaded_once_by_digest():
    body = RUN.split("ensure_trivy_db() {", 1)[1].split("\n}\n", 1)[0]
    assert "--download-db-only" in body and '--db-repository "$TRIVY_DB"' in body
