# Running ND WhatsApp Gateway 24/7 (Even When Your PC Is Shut Down)

## Honest Technical Fact
No app can run on a **single Windows PC while that PC is powered off**.
You have two ways to achieve continuous background operation:

### Option A — Auto-Start on Your Windows PC (While PC is On)
1. Double-click `source\install_autostart.bat`
2. It registers a Windows Task Scheduler job (`NDWhatsAppGateway`) that launches the gateway automatically every time you sign in.
3. Because **auto-reconnect persistence** is enabled (`wa_desired_connected=true`), once you scan the QR code and click **Connect WhatsApp**, the gateway automatically restores and reconnects your session after restarts — it stays connected until you explicitly click **Disconnect**.

### Option B — True 24/7 Cloud Hosting (Runs Even When Your PC Is Shut Down!)
Deploy `source/` on any always-on Linux VPS (Ubuntu 22.04/24.04 with >= 2 GB RAM) using Docker Compose:

```bash
cd source
docker compose up -d --build
```

Then put Nginx or Caddy with HTTPS in front of port `8787`:
- Your gateway runs 24/7 in the cloud even when your laptop/PC is completely turned off.
- Your external websites (Naidu Nexus, Hospital, School, Shop) call `https://whatsapp.yourdomain.com/api/v1/...` using your `ndwhatsapp_...` API key.
- Your WhatsApp session and SQLite database persist inside `./nd_gateway_data`.
- `restart: unless-stopped` ensures automatic restart if the server reboots.
