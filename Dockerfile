FROM mcr.microsoft.com/playwright/python:v1.48.0-noble

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
    && playwright install chromium

COPY . .

ENV ND_HOST=0.0.0.0 \
    ND_PORT=8787 \
    ND_DATA_DIR=/data \
    ND_OPEN_BROWSER=false \
    ND_NO_BROWSER=1

VOLUME ["/data"]
EXPOSE 8787

CMD ["python", "app.py"]
