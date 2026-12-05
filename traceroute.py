#!/usr/bin/env python3

# sudo "$(which python)"

"""
traceroute с поддержкой ICMP / TCP / UDP, IPv4 / IPv6 и вывода AS через whois.

Использование:
    sudo python3 traceroute.py [OPTIONS] IP_ADDRESS {tcp|udp|icmp}
Пример:
    sudo python3 traceroute.py -p 53 1.1.1.1 tcp
"""

import argparse
import ipaddress
import os
import sys
from typing import Optional


def parse_args(argv=None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="traceroute",
        usage="traceroute [OPTIONS] IP_ADDRESS {tcp|udp|icmp}",
    )
    p.add_argument("-t", dest="timeout", type=float, default=2.0,
                   help="таймаут ожидания ответа, с (по умолчанию 2)")
    p.add_argument("-p", dest="port", type=int, default=None,
                   help="порт (для tcp или udp)")
    p.add_argument("-n", dest="max_hops", type=int, default=30,
                   help="максимальное количество прыжков (по умолчанию 30)")
    p.add_argument("-v", dest="verbose", action="store_true",
                   help="выводить номер автономной системы для каждого IP")
    p.add_argument("ip", metavar="IP_ADDRESS")
    p.add_argument("proto", type=str.lower, choices=["tcp", "udp", "icmp"])
    args = p.parse_args(argv)

    try:
        ipaddress.ip_address(args.ip)
    except ValueError:
        p.error(f"некорректный IP-адрес: {args.ip}")
    if args.timeout <= 0:
        p.error("-t должен быть > 0")
    if args.max_hops < 1:
        p.error("-n должен быть >= 1")
    if args.port is not None and not (1 <= args.port <= 65535):
        p.error("-p должен быть в диапазоне 1..65535")
    return args


def format_hop(num: int, ip: Optional[str], rtt_ms: Optional[float],
               asn: Optional[int], verbose: bool) -> str:
    """Единственное место, формирующее строку вывода."""
    if ip is None:
        return f"{num} *"
    line = f"{num} {ip} {rtt_ms:.2f} ms"
    if verbose:
        line += f" AS{asn}" if asn is not None else " -"
    return line


def trace(args: argparse.Namespace) -> int:
    # Импорт здесь, чтобы --help и ошибки аргументов работали без scapy и root.
    from probes import make_prober, check_route
    from whois_client import AsResolver

    prober = make_prober(args.proto, args.ip, args.timeout, args.port)
    resolver = AsResolver(timeout=max(args.timeout, 5.0)) if args.verbose else None

    err = check_route(args.ip)
    if err:
        print(f"Нет маршрута до {args.ip}: {err}", file=sys.stderr)
        return 1

    for ttl in range(1, args.max_hops + 1):
        res = prober.probe(ttl)
        asn = resolver.lookup(res.ip) if (resolver and res.ip) else None
        print(format_hop(ttl, res.ip, res.rtt_ms, asn, args.verbose), flush=True)
        if res.final:
            break
    return 0


def main(argv=None) -> int:
    args = parse_args(argv)
    if os.geteuid() != 0:
        print("Нужны права root (raw-сокеты): запустите через sudo.", file=sys.stderr)
        return 1
    try:
        return trace(args)
    except PermissionError:
        print("Недостаточно прав для отправки raw-пакетов.", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
