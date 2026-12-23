# The pipeline's own tools image: the code scanner (Bandit), PyYAML for the gate, and Python for the model evaluation and the AI-policy checkers
# (they need the PostgreSQL driver, and the Project 01 checker the Markdown parser and the HTML sanitizer the renderer imports). The base image is pinned by digest. Nothing from the change is installed here.
FROM python:3.13.18-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7
RUN pip install --no-cache-dir bandit==1.9.4 pyyaml==6.0.5 "psycopg[binary]==3.3.10" markdown-it-py==4.4.0 nh3==0.3.8
WORKDIR /pipeline
