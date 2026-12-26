FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    FORESIGHT_DATA_DIR=/app/data \
    FORESIGHT_HOST=0.0.0.0 \
    FORESIGHT_PORT=5000

# Install ExifTool for real EXIF/GPS/document metadata extraction
RUN apt-get update \
    && apt-get install -y --no-install-recommends libimage-exiftool-perl \
    && rm -rf /var/lib/apt/lists/*

# Create unprivileged application user
RUN useradd --create-home --shell /bin/bash foresight

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -r requirements.txt

COPY --chown=foresight:foresight . .

RUN mkdir -p /app/data/vault /app/data/reports /app/data/samples \
    && chown -R foresight:foresight /app/data

USER foresight

EXPOSE 5000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/api/health', timeout=3)" || exit 1

CMD ["gunicorn", "--preload", "--bind", "0.0.0.0:5000", "--workers", "2", "--threads", "4", "--timeout", "120", "app:app"]
