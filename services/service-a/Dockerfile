FROM python:3.11-slim

RUN useradd -r -s /bin/false svcuser

WORKDIR /app

COPY app.py .

RUN mkdir -p /certs && chown -R svcuser:svcuser /app /certs

USER svcuser

EXPOSE 8001

CMD ["python", "app.py"]
