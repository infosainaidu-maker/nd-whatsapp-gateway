FROM mcr.microsoft.com/playwright/python:v1.66.1-noble

WORKDIR /app

# Install lightweight fonts for crisp Invoice/Receipt PDF rendering on Linux
# plus official Google Chrome Stable on amd64 so WhatsApp Web receives a real
# supported Google Chrome browser (avoiding the 'WhatsApp works with Google Chrome 100+'
# gate seen on stripped chrome-headless-shell).
RUN apt-get update && apt-get install -y --no-install-recommends fonts-dejavu-core ca-certificates curl gnupg \
    && if [ "$(dpkg --print-architecture)" = "amd64" ]; then \
         mkdir -p /etc/apt/keyrings \
         && curl -fsSL https://dl.google.com/linux/linux_signing_key.pub | gpg --dearmor -o /etc/apt/keyrings/google-chrome.gpg \
         && echo "deb [arch=amd64 signed-by=/etc/apt/keyrings/google-chrome.gpg] https://dl.google.com/linux/chrome/deb/ stable main" > /etc/apt/sources.list.d/google-chrome.list \
         && apt-get update \
         && apt-get install -y --no-install-recommends google-chrome-stable; \
       fi \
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
