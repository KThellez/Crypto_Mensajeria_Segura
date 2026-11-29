FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app

WORKDIR /app

# Si cryptography u otra dependencia requiere compilación en Linux, descomenta:
# RUN apt-get update && apt-get install -y --no-install-recommends \
#     build-essential \
#     && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -r requirements.txt

# Solo el codigo: los certificados y claves .pem nunca se copian a la imagen
COPY client/ ./client/
COPY server/ ./server/
COPY ui/ ./ui/
COPY scripts/ ./scripts/

# Genera certs/cert.pem y certs/key.pem si faltan (docker-compose monta ./certs,
# asi el certificado queda en el host para el cliente) y levanta el servidor con TLS
CMD ["sh", "-c", "python scripts/gen_cert.py && exec python -m uvicorn server.main:app --host 0.0.0.0 --port 8000 --ssl-keyfile /app/certs/key.pem --ssl-certfile /app/certs/cert.pem"]