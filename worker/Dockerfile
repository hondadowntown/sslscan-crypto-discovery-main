FROM python:3.11-alpine

COPY --from=sslscan-local:2.2.3 /sslscan /usr/local/bin/sslscan

WORKDIR /app
COPY worker.py /app/worker.py

RUN mkdir -p /app/scans

CMD ["python", "-u", "worker.py"]
