import asyncio
import json
import os
import time
import urllib.parse
import urllib.request

from geo import get_country

HOST = "0.0.0.0"
PORT = 2323
LOGFILE = "honeypot.log"
TIMEOUT = 30
MAX_LEN = 256
MAX_ATTEMPTS = 3
MAX_CONNECTIONS = 200  # сколько соединений обрабатываем одновременно
MIN_INTERVAL = 10  # не чаще одного уведомления в 10 секунд


def load_env(path=".env"):
    """Читает строки КЛЮЧ=значение из .env в переменные окружения."""
    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    key, value = line.split("=", 1)
                    os.environ.setdefault(key.strip(), value.strip())
    except FileNotFoundError:
        pass


load_env()
TG_TOKEN = os.environ.get("TELEGRAM_TOKEN")
TG_CHAT_ID = os.environ.get("TELEGRAM_CHAT_ID")
last_alert = 0.0


def log(event: dict) -> None:
    event["time"] = time.strftime("%Y-%m-%d %H:%M:%S")
    line = json.dumps(event, ensure_ascii=False)
    print(line)
    with open(LOGFILE, "a", encoding="utf-8") as f:
        f.write(line + "\n")


def send_telegram(text: str) -> None:
    if not TG_TOKEN or not TG_CHAT_ID:
        return
    url = f"https://api.telegram.org/bot{TG_TOKEN}/sendMessage"
    data = urllib.parse.urlencode(
        {"chat_id": TG_CHAT_ID, "text": text}).encode()
    try:
        urllib.request.urlopen(url, data=data, timeout=10)
    except Exception as e:
        # печатаем только тип ошибки, чтобы токен не попал в вывод
        print(f"Telegram: не удалось отправить ({type(e).__name__})")


async def alert(text: str) -> None:
    global last_alert
    now = time.time()
    if now - last_alert < MIN_INTERVAL:
        return
    last_alert = now
    await asyncio.to_thread(send_telegram, text)


async def ask(reader, writer, prompt: bytes) -> str:
    writer.write(prompt)
    await writer.drain()
    data = await asyncio.wait_for(reader.readline(), timeout=TIMEOUT)
    if not data:
        raise ConnectionError("closed")
    return data[:MAX_LEN].decode("utf-8", errors="replace").strip()


async def handle(reader, writer):
    peer = writer.get_extra_info("peername") or ("неизвестно", 0)
    ip, port = peer[0], peer[1]
    country = get_country(ip)
    log({"event": "connect", "ip": ip, "port": port, "country": country})
    try:
        writer.write(b"\r\nUbuntu 22.04.3 LTS\r\n")
        for _ in range(MAX_ATTEMPTS):
            user = await ask(reader, writer, b"server login: ")
            password = await ask(reader, writer, b"Password: ")
            log({"event": "login_attempt", "ip": ip, "country": country,
                 "user": user, "password": password})
            await alert(f"Ханипот: попытка входа\n"
                        f"IP: {ip}\n"
                        f"Страна: {country}\n"
                        f"Логин: {user[:50]}\n"
                        f"Пароль: {password[:50]}")
            await asyncio.sleep(1.5)
            writer.write(b"\r\nLogin incorrect\r\n")
    except (asyncio.TimeoutError, ConnectionError, ValueError):
        # ValueError бывает, когда клиент прислал строку длиннее лимита readline
        pass
    finally:
        log({"event": "disconnect", "ip": ip})
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


async def handle_limited(reader, writer, sem):
    async with sem:
        await handle(reader, writer)


async def main():
    sem = asyncio.Semaphore(MAX_CONNECTIONS)
    server = await asyncio.start_server(
        lambda r, w: handle_limited(r, w, sem), HOST, PORT)
    print(f"Honeypot слушает на {HOST}:{PORT}")
    if TG_TOKEN and TG_CHAT_ID:
        print("Telegram-уведомления включены")
    else:
        print("Telegram-уведомления выключены (нет токена или chat id в .env)")
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
