import json
from collections import Counter

LOGFILE = "data/honeypot.log"
PLAIN = "обычный логин и пароль"
BINARY = "двоичные данные"

SPECIFIC = [
    ("RTSP (камеры)", lambda t: "RTSP/" in t),
    ("SIP (IP-телефония)", lambda t: "SIP/2.0" in t or "sip:" in t or t.startswith(("Call-ID:", "CSeq:"))),
    ("RDP (рабочий стол Windows)", lambda t: "mstshash" in t),
    ("Kerberos", lambda t: "krbtgt" in t),
    ("TLS (шифрованное подключение)", lambda t: t.startswith("\x16\x03")),
    ("HTTP (веб)", lambda t: t.split(" ")[0] in (
        "GET", "POST", "HEAD", "PUT", "DELETE", "OPTIONS", "CONNECT", "TRACE")),
]


def classify_one(text):
    for name, test in SPECIFIC:
        if test(text):
            return name
    if any(ord(c) < 32 and c != "\t" for c in text) or "\ufffd" in text:
        return BINARY
    return None


def attempt_type(user, password):
    kinds = [classify_one(user), classify_one(password)]
    for kind in kinds:
        if kind and kind != BINARY:
            return kind
    if BINARY in kinds:
        return BINARY
    if not user.strip() and not password.strip():
        return "пустой ввод"
    return PLAIN


def build_report(logfile=LOGFILE, top=10):
    ips, countries, kinds = Counter(), Counter(), Counter()
    users, passwords, pairs = Counter(), Counter(), Counter()
    connects = attempts = 0
    try:
        with open(logfile, encoding="utf-8") as f:
            for line in f:
                try:
                    event = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if event.get("event") == "connect":
                    connects += 1
                    ips[event["ip"]] += 1
                    if event.get("country"):
                        countries[event["country"]] += 1
                elif event.get("event") == "login_attempt":
                    attempts += 1
                    user = event.get("user", "")
                    password = event.get("password", "")
                    kind = attempt_type(user, password)
                    kinds[kind] += 1
                    if kind == PLAIN:
                        users[user] += 1
                        passwords[password] += 1
                        pairs[(user, password)] += 1
    except FileNotFoundError:
        return f"Файл {logfile} не найден."

    lines = ["=== ОТЧЁТ ПО ЛОГАМ ХАНИПОТА ===",
             f"Всего подключений: {connects}",
             f"Вводов данных (логин/пароль или пробы): {attempts}"]

    def show(title, counter, fmt=repr):
        if not counter:
            return
        lines.append(f"\n{title}")
        for value, count in counter.most_common(top):
            lines.append(f"  {count:>4}  {fmt(value)}")

    show("Типы проб:", kinds, fmt=str)
    show("Топ стран:", countries, fmt=str)
    show("Топ IP-адресов:", ips, fmt=str)
    show("Настоящие логины:", users)
    show("Настоящие пароли:", passwords)
    show("Пары логин / пароль:", pairs,
         fmt=lambda v: f"{v[0]!r} / {v[1]!r}")
    return "\n".join(lines)


if __name__ == "__main__":
    print(build_report())
