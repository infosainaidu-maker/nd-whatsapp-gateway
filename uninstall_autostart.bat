@echo off
title ND WhatsApp Gateway - Remove Windows Auto-Start
schtasks /Delete /F /TN "NDWhatsAppGateway"
echo [DONE] Removed NDWhatsAppGateway from Windows Task Scheduler.
pause
