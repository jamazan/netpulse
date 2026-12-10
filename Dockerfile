FROM python:3.12-alpine
RUN apk add --no-cache arp-scan tzdata mtr iproute2 && pip install --no-cache-dir websockets pyyaml
WORKDIR /app
COPY config.py notifiers.py app.py health.py analytics.py ntopng.py pathtrace.py pathmon.py index.html ./
CMD ["python", "-u", "app.py"]
