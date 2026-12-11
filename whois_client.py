"""Определение AS по протоколу WHOIS (whois.cymru.com:43), без сторонних библиотек."""

import ipaddress
import socket
from typing import Optional

WHOIS_SERVER = "whois.cymru.com"
FALLBACK_IP = "216.31.12.15"
WHOIS_PORT = 43


def whois_query(query: str, timeout: float, host: str = WHOIS_SERVER) -> str:
    """Отправляет строку + CRLF, читает ответ до закрытия соединения."""
    with socket.create_connection((host, WHOIS_PORT), timeout=timeout) as s:
        s.settimeout(timeout)
        s.sendall(query.encode() + b"\r\n")
        chunks = []
        while True:
            data = s.recv(4096)
            if not data:
                break
            chunks.append(data)
    return b"".join(chunks).decode("utf-8", errors="replace")


def origin_as(ip: str, timeout: float, host: str = WHOIS_SERVER) -> Optional[int]:
    for line in whois_query(f" -v {ip}", timeout, host).splitlines():
        first = line.split("|")[0].strip()
        if first.isdigit():
            return int(first)
    return None


class AsResolver:
    def __init__(self, timeout: float = 5.0):
        self.timeout = timeout
        try:
            self.host = socket.gethostbyname(WHOIS_SERVER)
        except OSError:
            self.host = FALLBACK_IP

    def lookup(self, ip_str: str) -> Optional[int]:
        if not ipaddress.ip_address(ip_str).is_global:
            return None
        try:
            return origin_as(ip_str, self.timeout, self.host)
        except OSError:
            return None