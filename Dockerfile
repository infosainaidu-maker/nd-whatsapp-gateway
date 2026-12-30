FROM mcr.microsoft.com/playwright/python:v1.66.1-noble

WORKDIR /app

# Install lightweight fonts for crisp Invoice/Receipt PDF rendering on Linux
RUN apt-get update && apt-get install -y --no-install-recommends fonts-dejavu-core \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

ENV ND_HOST=0.0.0.0 \
    ND_PORT=8787 \
    ND_DATA_DIR=/data \
    ND_OPEN_BROWSER=false \
    ND_NO_BROWSER=1 \
    PLAYWRIGHT_BROWSERS_PATH=/ms-playwright \
    PYTHONUNBUFFERED=1

VOLUME ["/data"]
EXPOSE 8787

CMD ["python", "app.py"]
