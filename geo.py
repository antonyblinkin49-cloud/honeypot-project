import ipaddress
import maxminddb

DB_PATH = "dbip.mmdb"
_reader = None


def get_country(ip: str) -> str:
    """Определяет страну по IP через локальную базу DB-IP."""
    global _reader
    try:
        if ipaddress.ip_address(ip).is_private:
            return "локальная сеть"
    except ValueError:
        return "неизвестно"
    try:
        if _reader is None:
            _reader = maxminddb.open_database(DB_PATH)
        record = _reader.get(ip)
    except Exception as e:
        print(f"GeoIP: ошибка базы ({type(e).__name__})")
        return "неизвестно"
    if not record or "country" not in record:
        return "неизвестно"
    country = record["country"]
    names = country.get("names", {})
    return names.get("ru") or names.get("en") or country.get("iso_code", "неизвестно")
