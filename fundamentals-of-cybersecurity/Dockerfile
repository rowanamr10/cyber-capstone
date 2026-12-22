# The Blue pipeline. Build context is the repository root (it needs shared/).
FROM python:3.12-slim
WORKDIR /app/fundamentals-of-cybersecurity
COPY fundamentals-of-cybersecurity/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY shared /app/shared
COPY fundamentals-of-cybersecurity .
CMD ["sh", "-c", "python triage.py && python respond.py && python export.py"]
