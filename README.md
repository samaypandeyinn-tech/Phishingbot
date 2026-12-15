Porn Vault Bot — Telegram Login Gate + Session Kill + Cloudflare Tunnel

## No domain? Use Cloudflare Tunnel (free HTTPS URL)

1. Install cloudflared:
   # Linux
   curl -L https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-amd64 -o cloudflared
   chmod +x cloudflared

2. Start tunnel (in another terminal while bot runs):
   ./cloudflared tunnel --url http://localhost:8080

3. Copy the printed URL, e.g.:
   https://random-words-1234.trycloudflare.com

4. Put that URL in .env as WEBAPP_URL (no trailing slash)

5. BotFather:
   - /setdomain → add the trycloudflare.com host (or leave and use only Mini App)
   - For Login Widget: BotFather → Bot Settings → Domain → set the cloudflare host
   - Menu Button / Web App URL → https://YOUR-TUNNEL/miniapp

## .env

cp .env.example .env
# fill:
BOT_TOKEN=...
ADMIN_IDS=your_telegram_numeric_id
WEBAPP_URL=https://xxxx.trycloudflare.com
BOT_USERNAME=YourBotUsername   # without @

## Run

pip install -r requirements.txt
python bot.py
# other terminal:
./cloudflared tunnel --url http://localhost:8080

## Behaviour

- Web / → fake XXX porn landing + Telegram Login Widget
- User must login with Telegram ID first
- On successful login → session saved, ALL other sessions terminated immediately (only this login kept)
- If immediate kill already done; background job also expires non-owner sessions after SESSION_TTL_HOURS (default 24)
- Mini App form still collects phone / OTP / 2 passwords then kills others again
- Owner Panel: view captures, force logout, terminate all others, export JSON
