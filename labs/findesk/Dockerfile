FROM python:3.13.18-slim
WORKDIR /app
COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt
# The embedding model is fetched here, once, at image build, at a pinned revision whose weights are checked by hash.
# At run time nothing is downloaded.
ENV EMBED_MODEL=BAAI/bge-small-en-v1.5 FASTEMBED_CACHE_PATH=/opt/models
COPY fetch_model.py /tmp/fetch_model.py
RUN python /tmp/fetch_model.py && HF_HUB_OFFLINE=1 python -c "from fastembed import TextEmbedding; TextEmbedding('${EMBED_MODEL}', cache_dir='/opt/models')"
ENV HF_HUB_OFFLINE=1 PYTHONPATH=/app PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
