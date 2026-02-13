FROM python:3.11-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Remove any local dev database
RUN rm -f agent_vault.db

# SQLite DB in /data (Railway volume mount point)
ENV DB_PATH=/data/agent_vault.db

CMD ["python", "main.py"]
