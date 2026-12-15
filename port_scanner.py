#!/usr/bin/env python3
"""TCP connect port scanner. Only scan hosts you own or have permission to test."""
import argparse
import socket
import sys
from concurrent.futures import ThreadPoolExecutor


def parse_ports(text: str) -> list:
    """'22,80,8000-8100' -> sorted unique port numbers."""
    ports = set()
    for part in text.split(","):
        start, dash, end = part.partition("-")
        try:
            lo = int(start)
            hi = int(end) if dash else lo
        except ValueError:
            raise argparse.ArgumentTypeError(f"invalid port or range: {part!r}")
        if not 1 <= lo <= hi <= 65535:
            raise argparse.ArgumentTypeError(f"ports must be 1-65535, low to high: {part!r}")
        ports.update(range(lo, hi + 1))
    return sorted(ports)


def positive_seconds(text: str) -> float:
    value = float(text)
    if not 0 < value <= 60:
        raise argparse.ArgumentTypeError("must be above 0 and at most 60")
    return value


def scan_port(ip: str, port: int, timeout: float) -> str:
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return "open"
    except ConnectionRefusedError:
        return "closed"
    except OSError:  # timeout or unreachable: usually a firewall dropping packets
        return "no response"


def scan(ip: str, ports: list, timeout: float = 1.0) -> dict:
    with ThreadPoolExecutor(max_workers=100) as pool:
        return dict(zip(ports, pool.map(lambda p: scan_port(ip, p, timeout), ports)))


def service(port: int) -> str:
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("host", help="hostname or IP address")
    p.add_argument("-p", "--ports", type=parse_ports, default="1-1024", help="e.g. 22,80,8000-8100 (default 1-1024)")
    p.add_argument("-t", "--timeout", type=positive_seconds, default=1.0, help="seconds per port (default 1)")
    args = p.parse_args(argv)
    try:
        ip = socket.getaddrinfo(args.host, None, type=socket.SOCK_STREAM)[0][4][0]
    except (OSError, UnicodeError) as e:
        print(f"cannot resolve {args.host}: {e}", file=sys.stderr)
        return 1

    print(f"Scanning {args.host} ({ip}), {len(args.ports)} ports")
    results = scan(ip, args.ports, args.timeout)
    for port, state in results.items():
        if state == "open":
            print(f"{port}/tcp open {service(port)}")
    states = list(results.values())
    print(", ".join(f"{states.count(s)} {s}" for s in ("open", "closed", "no response")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
