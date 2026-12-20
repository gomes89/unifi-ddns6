FROM python:3.13-alpine

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir --disable-pip-version-check -r requirements.txt
COPY dynamic_dns.py .

# Runs once and exits; schedule it (e.g. a Kubernetes CronJob)
USER nobody
ENTRYPOINT ["python", "-u", "/app/dynamic_dns.py"]
