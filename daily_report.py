import json
import os
import tempfile
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

from report import build_report

os.chdir(os.path.dirname(os.path.abspath(__file__)))

# токен и chat id из .env
env = {}
with open(".env", encoding="utf-8") as f:
    for line in f:
        if "=" in line:
            key, value = line.strip().split("=", 1)
            env[key.strip()] = value.strip()

# оставляем только записи за последние 24 часа (время в журнале UTC)
since = (datetime.now(timezone.utc) - timedelta(days=1)).strftime("%Y-%m-%d %H:%M:%S")
with tempfile.NamedTemporaryFile("w", suffix=".log", encoding="utf-8") as tmp:
    with open("data/honeypot.log", encoding="utf-8") as f:
        for line in f:
            try:
                if json.loads(line).get("time", "") >= since:
                    tmp.write(line)
            except json.JSONDecodeError:
                continue
    tmp.flush()
    text = "Ханипот: сводка за сутки\n\n" + build_report(tmp.name, top=5)

url = f"https://api.telegram.org/bot{env['TELEGRAM_TOKEN']}/sendMessage"
data = urllib.parse.urlencode(
    {"chat_id": env["TELEGRAM_CHAT_ID"], "text": text[:4000]}).encode()
try:
    urllib.request.urlopen(url, data=data, timeout=15)
    print("Сводка отправлена")
except Exception as e:
    print(f"Не удалось отправить: {type(e).__name__}")
