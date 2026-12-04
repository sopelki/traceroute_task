"""Построение и отправка проб (ICMP / UDP / TCP, IPv4 / IPv6) на scapy."""

import ipaddress
import logging
import random
import subprocess
from dataclasses import dataclass
from typing import Optional

logging.getLogger("scapy").setLevel(logging.ERROR)

from scapy.config import conf
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import (
    ICMPv6DestUnreach,
    ICMPv6EchoReply,
    ICMPv6EchoRequest,
    ICMPv6TimeExceeded,
    IPv6,
)
from scapy.packet import Raw
from scapy.sendrecv import sr

conf.verb = 0

DEFAULT_PORTS = {"tcp": 80, "udp": 33434, "icmp": None}


@dataclass
class ProbeResult:
    ip: Optional[str] = None  # None -> таймаут
    rtt_ms: Optional[float] = None
    final: bool = False  # True -> достигли цели (или дальше идти нельзя)


class Prober:
    proto = ""

    def __init__(self, dst: str, timeout: float, port: Optional[int] = None):
        self.dst = dst
        self.timeout = timeout
        self.v6 = ipaddress.ip_address(dst).version == 6
        self.port = port if port is not None else DEFAULT_PORTS[self.proto]
        self.ident = random.randint(1, 0xFFFF)
        self.sport = random.randint(33000, 60000)

    # ---- построение пакета ----
    def _ip(self, ttl: int):
        if self.v6:
            return IPv6(dst=self.dst, hlim=ttl)
        return IP(dst=self.dst, ttl=ttl)

    def build(self, ttl: int):
        raise NotImplementedError

    # ---- классификация ответа ----
    def _is_time_exceeded(self, recv) -> bool:
        if self.v6:
            return recv.haslayer(ICMPv6TimeExceeded)
        return recv.haslayer(ICMP) and recv[ICMP].type == 11

    def _is_unreachable(self, recv) -> bool:
        if self.v6:
            return recv.haslayer(ICMPv6DestUnreach)
        return recv.haslayer(ICMP) and recv[ICMP].type == 3

    def is_final(self, recv) -> bool:
        raise NotImplementedError

    # ---- отправка одной пробы ----
    def probe(self, ttl: int) -> ProbeResult:
        pkt = self.build(ttl)
        answered, _ = sr(pkt, timeout=self.timeout, verbose=0, retry=0)
        if not answered:
            return ProbeResult()
        sent, recv = answered[0]
        src = recv[IPv6].src if self.v6 else recv[IP].src
        rtt = (recv.time - sent.sent_time) * 1000.0
        return ProbeResult(src, rtt, self.is_final(recv))


class ICMPProber(Prober):
    proto = "icmp"

    def build(self, ttl: int):
        if self.v6:
            icmp = ICMPv6EchoRequest(id=self.ident, seq=ttl)
        else:
            icmp = ICMP(id=self.ident, seq=ttl)
        return self._ip(ttl) / icmp

    def is_final(self, recv) -> bool:
        if self._is_unreachable(recv):
            return True
        if self._is_time_exceeded(recv):
            return False
        if self.v6:
            return recv.haslayer(ICMPv6EchoReply)
        return recv.haslayer(ICMP) and recv[ICMP].type == 0


class UDPProber(Prober):
    proto = "udp"

    def build(self, ttl: int):
        return self._ip(ttl) / UDP(sport=self.sport, dport=self.port) / Raw(b"\x00" * 32)

    def is_final(self, recv) -> bool:
        # Port Unreachable от цели; любой другой Unreachable тоже завершает трассу.
        if self._is_unreachable(recv):
            return True
        if self._is_time_exceeded(recv):
            return False
        return recv.haslayer(UDP)  # сама цель ответила UDP-датаграммой


class TCPProber(Prober):
    proto = "tcp"

    def build(self, ttl: int):
        return self._ip(ttl) / TCP(
            sport=self.sport, dport=self.port, flags="S", seq=random.randint(0, 2 ** 32 - 1)
        )

    def is_final(self, recv) -> bool:
        if self._is_unreachable(recv):
            return True
        if self._is_time_exceeded(recv):
            return False
        return recv.haslayer(TCP)  # SYN-ACK или RST


_PROBERS = {"icmp": ICMPProber, "udp": UDPProber, "tcp": TCPProber}


def make_prober(proto: str, dst: str, timeout: float, port: Optional[int] = None) -> Prober:
    return _PROBERS[proto](dst, timeout, port)


def check_route(dst: str) -> Optional[str]:
    """Linux/iproute2: None -> маршрут есть, иначе текст ошибки."""
    fam = "-6" if ipaddress.ip_address(dst).version == 6 else "-4"
    r = subprocess.run(["ip", fam, "route", "get", dst],
                       capture_output=True, text=True)
    return None if r.returncode == 0 else (r.stderr.strip() or "нет маршрута")
