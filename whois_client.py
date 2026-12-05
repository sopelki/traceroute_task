"""Определение AS по протоколу WHOIS (whois.cymru.com:43), без сторонних библиотек."""

import ipaddress
import socket
from typing import Dict, Optional

WHOIS_SERVER = "whois.cymru.com"
WHOIS_PORT = 43


def whois_query(query: str, timeout: float) -> str:
    """Отправить строку + CRLF, читать ответ до закрытия соединения."""
    with socket.create_connection((WHOIS_SERVER, WHOIS_PORT), timeout=timeout) as s:
        s.settimeout(timeout)
        s.sendall(query.encode() + b"\r\n")
        chunks = []
        while True:
            data = s.recv(4096)
            if not data:
                break
            chunks.append(data)
    return b"".join(chunks).decode("utf-8", errors="replace")


def origin_as(ip: str, timeout: float) -> Optional[int]:
    # AS | IP | BGP Prefix | CC | Registry | Allocated | AS Name
    # Заголовок начинается с "AS", поэтому берём только строки, где первое поле - число.
    for line in whois_query(f"-v {ip}", timeout).splitlines():
        first = line.split("|")[0].strip()
        if first.isdigit():
            return int(first)
    return None


class AsResolver:
    def __init__(self, timeout: float = 5.0):
        self.timeout = timeout
        self._cache: Dict[str, Optional[int]] = {}

    def lookup(self, ip_str: str) -> Optional[int]:
        if ip_str in self._cache:
            return self._cache[ip_str]
        result = None
        if ipaddress.ip_address(ip_str).is_global:  # приватные и CGNAT не ищем
            try:
                result = origin_as(ip_str, self.timeout)
            except OSError:  # сеть, DNS, таймаут
                pass
        self._cache[ip_str] = result
        return result