# Honeypot (учебный проект)

Телнет-приманка на Python (asyncio, порт 2323) с логированием в JSON, определением страны по локальной базе DB-IP, уведомлениями в Telegram, суточной сводкой и дашбордом Grafana.

## Схема

Интернет → облачный фаервол Vultr (22, 2323) → Docker → honeypot.py → JSON-лог → GeoIP / Telegram / SQLite → Grafana (через SSH-туннель).

## Запуск

1. `cp .env.example .env` и заполнить `TELEGRAM_TOKEN`, `TELEGRAM_CHAT_ID`.
2. `sudo docker compose up -d --build`.
3. Проверка: `sudo docker compose ps`, `tail -n 5 data/honeypot.log`.

> `user:` в `docker-compose.yml` — это uid пользователя хоста (`id`). На VPS 1001, в виртуалке 1000. Поменяй под свою машину, иначе контейнер не запишет в `data/`.

## Состав

- `honeypot.py` — сервер, лог, Telegram-алерты
- `geo.py` — страна по IP (DB-IP Lite)
- `report.py`, `daily_report.py` — отчёт и суточная сводка
- `make_db.py`, `grafana/` — SQLite + Grafana
- `Dockerfile`, `docker-compose*.yml` — запуск

## Лицензия данных

IP Geolocation by DB-IP (https://db-ip.com), лицензия CC BY 4.0.

## Статус

Учебный проект, не для продакшена.
