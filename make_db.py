import json
import os
import sqlite3
from datetime import datetime, timezone

from report import attempt_type

os.chdir(os.path.dirname(os.path.abspath(__file__)))
os.makedirs("grafana-data", exist_ok=True)

db = sqlite3.connect("grafana-data/honeypot.db")
db.execute("""CREATE TABLE IF NOT EXISTS events (
    ts INTEGER, event TEXT, ip TEXT, port INTEGER, country TEXT,
    login TEXT, password TEXT, kind TEXT,
    UNIQUE (ts, event, ip, port, login, password))""")


def safe(text):
    """Невидимые символы превращаем в безопасные коды вроде \\x16."""
    return repr(text)[1:-1]


rows = []
with open("data/honeypot.log", encoding="utf-8") as f:
    for line in f:
        try:
            e = json.loads(line)
            t = datetime.strptime(e["time"], "%Y-%m-%d %H:%M:%S")
        except (ValueError, KeyError):
            continue
        if e.get("event") not in ("connect", "login_attempt"):
            continue
        user, password, kind = e.get("user", ""), e.get("password", ""), ""
        if e["event"] == "login_attempt":
            kind = attempt_type(user, password)
        rows.append((int(t.replace(tzinfo=timezone.utc).timestamp()),
                     e["event"], e.get("ip", ""), e.get("port", 0),
                     e.get("country", ""), safe(user), safe(password), kind))

# записи, которые уже есть в базе, повторно не добавляются
db.executemany("INSERT OR IGNORE INTO events VALUES (?,?,?,?,?,?,?,?)", rows)
db.commit()
total = db.execute("SELECT COUNT(*) FROM events").fetchone()[0]
db.close()
print(f"Готово, записей в базе: {total}")
