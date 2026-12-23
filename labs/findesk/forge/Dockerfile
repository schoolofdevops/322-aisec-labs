# The lab's local git server, fake payment provider and workspace image: git, a shell, Python's standard library and gitleaks.
# gitleaks is copied from the same digest-pinned image that Project 11's pipeline runs (one version of the scanner in the whole course),
# so the server's secret scan needs no network at run time.
FROM ghcr.io/gitleaks/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f AS gitleaks
FROM alpine:3.22
RUN apk add --no-cache git=2.49.1-r0 git-daemon=2.49.1-r0 python3=3.12.16-r0 && adduser -D -u 1000 dev
COPY --from=gitleaks /usr/bin/gitleaks /usr/local/bin/gitleaks
COPY forge.py /opt/forge.py
COPY hooks /opt/hooks
RUN chmod +x /opt/hooks/*
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
CMD ["python3", "/opt/forge.py", "serve"]
