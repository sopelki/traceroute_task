"""
Определение номера автономной системы по протоколу whois (raw-сокет, порт 43).

Схема:
  1. whois.iana.org -> поле `refer:` указывает нужный RIR (работает для IPv4 и IPv6).
  2. Запрос к RIR в его формате, из ответа берётся origin / OriginAS / aut-num.
  3. Если RIR не отдал AS (например, у ARIN поле часто пустое) -- запасной
     вариант: whois.cymru.com (тоже обычный whois, без библиотек).
"""

import ipaddress
import re
import socket
from typing import Dict, Optional

IANA = "whois.iana.org"
CYMRU = "whois.cymru.com"
WHOIS_PORT = 43

_REFER_RE = re.compile(r"^\s*refer\s*:\s*(\S+)", re.I | re.M)
# RIPE/APNIC/AFRINIC: origin:  AS13335 ; ARIN: OriginAS: AS15169 ; LACNIC: aut-num: AS64496
_AS_RE = re.compile(r"^\s*(?:origin|originas|aut-num)\s*:\s*(?:AS)?(\d+)", re.I | re.M)
_CYMRU_RE = re.compile(r"^\s*(\d+)", re.M)


def whois_query(server: str, query: str, timeout: float) -> str:
    with socket.create_connection((server, WHOIS_PORT), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(query.encode("ascii", "ignore") + b"\r\n")
        chunks = []
        while True:
            data = sock.recv(4096)
            if not data:
                break
            chunks.append(data)
    return b"".join(chunks).decode("utf-8", errors="replace")


def _format_query(server: str, ip: str) -> str:
    server = server.lower()
    if server == "whois.arin.net":
        return f"n + {ip}"
    if server == "whois.apnic.net":
        return f"-V Md5.5.7 {ip}"
    return ip  # RIPE, LACNIC, AFRINIC


class AsResolver:
    def __init__(self, timeout: float = 5.0, use_fallback: bool = True):
        self.timeout = timeout
        self.use_fallback = use_fallback
        self._cache: Dict[str, Optional[int]] = {}

    def lookup(self, ip_str: str) -> Optional[int]:
        """Возвращает номер AS или None (приватный адрес / не найдено / ошибка сети)."""
        if ip_str in self._cache:
            return self._cache[ip_str]
        try:
            result = self._lookup(ip_str)
        except (OSError, ValueError):
            result = None
        self._cache[ip_str] = result
        return result

    def _lookup(self, ip_str: str) -> Optional[int]:
        ip = ipaddress.ip_address(ip_str)
        if not ip.is_global:  # private, loopback, link-local, CGNAT и т.д.
            return None

        asn = self._from_rir(ip_str)
        if asn is None and self.use_fallback:
            asn = self._from_cymru(ip_str)
        return asn

    def _from_rir(self, ip_str: str) -> Optional[int]:
        try:
            iana = whois_query(IANA, ip_str, self.timeout)
            m = _REFER_RE.search(iana)
            if not m:
                return None
            server = m.group(1)
            text = whois_query(server, _format_query(server, ip_str), self.timeout)
        except OSError:
            return None
        m = _AS_RE.search(text)
        return int(m.group(1)) if m else None

    def _from_cymru(self, ip_str: str) -> Optional[int]:
        try:
            text = whois_query(CYMRU, f" -v {ip_str}", self.timeout)
        except OSError:
            return None
        m = _CYMRU_RE.search(text)  # строка заголовка начинается с "AS", не с цифры
        return int(m.group(1)) if m else None
