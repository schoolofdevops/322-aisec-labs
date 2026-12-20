# The lab's local git server, fake payment provider and workspace image: git, a shell and Python's standard library, nothing else.
FROM alpine:3.22
RUN apk add --no-cache git=2.49.1-r0 git-daemon=2.49.1-r0 python3=3.12.16-r0 && adduser -D -u 1000 dev
COPY forge.py /opt/forge.py
COPY hooks /opt/hooks
RUN chmod +x /opt/hooks/*
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
CMD ["python3", "/opt/forge.py", "serve"]
