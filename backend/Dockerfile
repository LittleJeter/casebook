FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN groupadd -g 10001 casebook && \
    useradd -u 10001 -g casebook -m -s /usr/sbin/nologin casebook

WORKDIR /app

COPY pyproject.toml ./
COPY app ./app
COPY detections ./detections

RUN pip install --no-cache-dir . && chown -R casebook:casebook /app

USER 10001:10001
EXPOSE 8030

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8030"]
