# Project 06 tools image (findesk-supply:p06), built on first use by ./findesk supply: cosign (checked by hash), the CycloneDX SBOM
# generator, pytest, and two real wheels for the lab's local package index. The application image does not carry any of it.
# The base is pinned by digest and every package by hash: the image does what the project teaches.
FROM python:3.13.18-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir --require-hashes -r /tmp/requirements.txt && pip check
COPY wheels.txt /tmp/wheels.txt
COPY fetch_tools.py /tmp/fetch_tools.py
RUN python /tmp/fetch_tools.py
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 COSIGN_PASSWORD=
WORKDIR /app/supply
