FROM python:3.13-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends openssh-client openssl poppler-utils \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 10001 --create-home appuser \
    && install -d -o appuser -g appuser -m 0700 /state

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY *.py *.html ./
COPY fixtures/ fixtures/

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    CHAINSHIFT_STATE=/state \
    CHAINSHIFT_OLLAMA_URL=http://host.docker.internal:11434
USER 10001
EXPOSE 8876
CMD ["python", "-m", "uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8876", "--no-proxy-headers"]
