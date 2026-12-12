"""Определение AS по протоколу WHOIS (TCP/43): IANA -> RIR -> RADB"""

import ipaddress
import re
import socket
from typing import Dict, Optional

WHOIS_PORT = 43
IANA = "whois.iana.org"
RADB = "whois.radb.net"

QUERY_FORMAT = {
    "whois.arin.net": "n + {}",
    "whois.apnic.net": "-V Md5.5.7 {}",
}

REFER_RE = re.compile(r"^refer:[ \t]*(\S+)", re.IGNORECASE | re.MULTILINE)
ORIGIN_RE = re.compile(
    r"^(?:origin|originas):[ \t]*(?:AS)?(\d+)",
    re.IGNORECASE | re.MULTILINE,
)


def whois_query(server: str, query: str, timeout: float) -> str:
    with socket.create_connection((server, WHOIS_PORT), timeout=timeout) as s:
        s.settimeout(timeout)
        s.sendall(query.encode() + b"\r\n")
        chunks = []
        while True:
            data = s.recv(4096)
            if not data:
                break
            chunks.append(data)
    return b"".join(chunks).decode("utf-8", errors="replace")


def _origin(text: str) -> Optional[int]:
    m = ORIGIN_RE.search(text)
    return int(m.group(1)) if m else None


def origin_as(ip: str, timeout: float) -> Optional[int]:
    m = REFER_RE.search(whois_query(IANA, ip, timeout))
    if m:
        server = m.group(1)
        asn = _origin(
            whois_query(server, QUERY_FORMAT.get(server, "{}").format(ip), timeout),
        )
        if asn is not None:
            return asn
    return _origin(whois_query(RADB, ip, timeout))


class AsResolver:
    def __init__(self, timeout: float = 5.0):
        self.timeout = timeout
        self._cache: Dict[str, Optional[int]] = {}

    def lookup(self, ip_str: str) -> Optional[int]:
        if ip_str in self._cache:
            return self._cache[ip_str]
        result = None
        if ipaddress.ip_address(ip_str).is_global:
            try:
                result = origin_as(ip_str, self.timeout)
            except OSError:
                pass
        self._cache[ip_str] = result
        return result
