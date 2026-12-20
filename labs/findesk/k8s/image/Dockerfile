# The one image of Project 12: every workload in the cluster runs this service (see workload.py). Build: ./findesk k8s up
# The base image is pinned by tag and digest: the digest of the python:3.13.18-slim image this lab was validated on (docker image inspect, RepoDigests).
FROM python:3.13.18-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
COPY workload.py /srv/workload.py
ENTRYPOINT ["python", "-u", "/srv/workload.py"]
