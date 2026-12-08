FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 \
    HF_HOME=/opt/huggingface TRANSFORMERS_CACHE=/opt/huggingface SENTENCE_TRANSFORMERS_HOME=/opt/huggingface \
    EMBEDDING_MODEL=all-MiniLM-L6-v2 RERANKER_MODEL=cross-encoder/ms-marco-MiniLM-L-6-v2
ARG EMBEDDING_MODEL=all-MiniLM-L6-v2
ARG RERANKER_MODEL=cross-encoder/ms-marco-MiniLM-L-6-v2
ENV EMBEDDING_MODEL=${EMBEDDING_MODEL} RERANKER_MODEL=${RERANKER_MODEL}
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential curl tesseract-ocr libgl1 libglib2.0-0 libgomp1 postgresql-client \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt .
RUN pip install --upgrade pip && pip install -r requirements.txt && \
    python -m spacy download en_core_web_sm && \
    python -c 'import os; from sentence_transformers import SentenceTransformer, CrossEncoder; SentenceTransformer(os.environ["EMBEDDING_MODEL"]); CrossEncoder(os.environ["RERANKER_MODEL"])'
COPY . .
RUN useradd --system --uid 10001 --create-home appuser \
    && mkdir -p /app/uploads /app/chroma_db /app/backups /opt/huggingface \
    && chown -R appuser:appuser /app /opt/huggingface
USER appuser
EXPOSE 8000
CMD ["gunicorn", "--workers", "2", "--threads", "4", "--timeout", "180", "--graceful-timeout", "30", "--bind", "0.0.0.0:8000", "wsgi:app"]
