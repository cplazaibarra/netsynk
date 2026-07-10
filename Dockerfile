FROM python:3.10-slim

# Instalar Nmap (necesario para el descubrimiento de red de la Fase 2)
RUN apt-get update && apt-get install -y --no-install-recommends \
    nmap \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Copiar código y plantillas
COPY app.py .
COPY templates/ ./templates/

# Puerto en el que corre la aplicación
EXPOSE 5004

# Iniciar el servidor
CMD ["python3", "app.py"]
