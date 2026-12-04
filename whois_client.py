"""Определение AS по BGP-данным RIPEstat (HTTPS, порт 443)."""

import ipaddress
import json
import logging
import urllib.parse
import urllib.request
from typing import Dict, Optional

log = logging.getLogger(__name__)

RIPESTAT_URL = "https://stat.ripe.net/data/network-info/data.json?resource={}"
USER_AGENT = "traceroute-task/1.0"


def ripestat_origin(ip: str, timeout: float) -> Optional[int]:
    """Origin AS по BGP-анонсу. None, если префикс не анонсирован или AS не найден."""
    url = RIPESTAT_URL.format(urllib.parse.quote(ip))
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.load(resp)
    asns = (data.get("data") or {}).get("asns") or []
    return int(asns[0]) if asns else None


class AsResolver:
    def __init__(self, timeout: float = 5.0):
        self.timeout = timeout
        self._cache: Dict[str, Optional[int]] = {}

    def lookup(self, ip_str: str) -> Optional[int]:
        if ip_str in self._cache:
            return self._cache[ip_str]
        result = None
        ip = ipaddress.ip_address(ip_str)
        if ip.is_global:  # приватные и CGNAT-адреса не ищем
            try:
                result = ripestat_origin(str(ip), self.timeout)
            except (OSError, ValueError, KeyError, TypeError, IndexError) as e:
                # OSError покрывает URLError, HTTPError, тайм-ауты и ошибки DNS
                log.warning("RIPEstat: не удалось получить AS для %s (%s)", ip, e)
        self._cache[ip_str] = result
        return result
