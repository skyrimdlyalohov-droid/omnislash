FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN pip install --no-cache-dir gunicorn==23.0.0

WORKDIR /app
COPY app.py relay.py entrypoint.sh ./
RUN chmod 0755 /app/entrypoint.sh

EXPOSE 19090 19091
ENTRYPOINT ["/app/entrypoint.sh"]
