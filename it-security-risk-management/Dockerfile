# The GRC platform. Build context is the repository root: it needs shared/, and the AI model register
# checks its claims against the source code of the Red and Blue projects.
FROM python:3.12-slim
WORKDIR /app/it-security-risk-management
COPY it-security-risk-management/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt anthropic==2.25.0
COPY shared /app/shared
COPY software-security /app/software-security
COPY fundamentals-of-cybersecurity /app/fundamentals-of-cybersecurity
COPY it-security-risk-management .
# 0.0.0.0 is inside the container only. docker-compose.yml publishes the port on this computer alone.
CMD ["python", "serve.py", "--host", "0.0.0.0"]
