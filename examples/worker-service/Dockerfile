# Secure Worker Service Dockerfile
FROM python:3.11-slim

# Create non-root user
RUN groupadd -r worker && useradd -r -g worker worker

WORKDIR /app

# Install dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application
COPY --chown=worker:worker . .

# Security: Run as non-root
USER worker

ENV PYTHONUNBUFFERED=1

CMD ["python", "worker.py"]
