FROM python:3.12-slim

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    libpq-dev \
    && rm -rf /var/lib/apt/lists/*

COPY backend/requirements.txt /app/backend/requirements.txt
RUN pip install --no-cache-dir -r /app/backend/requirements.txt

COPY backend/ /app/backend/
COPY database/ /app/database/

COPY yara-rules/ /app/yara-rules/
COPY ml/ /app/ml/

ENV PYTHONPATH=/app/backend
EXPOSE 8000

CMD ["sh", "-c", "(alembic -c /app/backend/alembic.ini upgrade head || true) && uvicorn app.main:app --app-dir /app/backend --host 0.0.0.0 --port ${PORT:-8000}"]
