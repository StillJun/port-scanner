#!/usr/bin/env python3
"""
Port Scanner
A multithreaded TCP port scanner with banner grabbing and JSON export.

Usage:
    python scanner.py <target> [options]

Examples:
    python scanner.py 192.168.1.1
    python scanner.py example.com -p 1-1000
    python scanner.py 10.0.0.5 -p 22,80,443,8080 --timeout 0.5
    python scanner.py 10.0.0.5 -p 1-65535 -t 200 --json results.json
"""

import argparse
import json
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS",
    445: "SMB", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
    6379: "Redis", 8080: "HTTP-Alt", 8443: "HTTPS-Alt",
}


def parse_ports(port_arg: str) -> list[int]:
    """Parse a port argument like '80', '1-1000', or '22,80,443' into a list of ints."""
    ports = set()
    for chunk in port_arg.split(","):
        chunk = chunk.strip()
        if "-" in chunk:
            start, end = chunk.split("-")
            start, end = int(start), int(end)
            if start < 1 or end > 65535 or start > end:
                raise ValueError(f"Invalid port range: {chunk}")
            ports.update(range(start, end + 1))
        else:
            port = int(chunk)
            if port < 1 or port > 65535:
                raise ValueError(f"Invalid port: {port}")
            ports.add(port)
    return sorted(ports)


def grab_banner(sock: socket.socket) -> str:
    """Try to read a short banner from an open socket. Returns '' if nothing comes back."""
    try:
        sock.settimeout(1.0)
        data = sock.recv(128)
        return data.decode(errors="ignore").strip()
    except (socket.timeout, OSError):
        return ""


def scan_port(target: str, port: int, timeout: float) -> dict | None:
    """Attempt a TCP connection to a single port. Returns result dict if open, else None."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            result = sock.connect_ex((target, port))
            if result == 0:
                service = COMMON_PORTS.get(port, "unknown")
                banner = grab_banner(sock)
                return {"port": port, "service": service, "banner": banner}
    except OSError:
        pass
    return None


def resolve_target(target: str) -> str:
    """Resolve a hostname to an IP address, raising a clear error if it fails."""
    try:
        return socket.gethostbyname(target)
    except socket.gaierror:
        print(f"[!] Could not resolve host: {target}")
        sys.exit(1)


def run_scan(target: str, ports: list[int], timeout: float, max_threads: int) -> list[dict]:
    ip = resolve_target(target)
    print(f"\nScanning {target} ({ip})")
    print(f"Ports: {len(ports)} | Timeout: {timeout}s | Threads: {max_threads}\n")

    open_ports = []
    start = time.time()

    with ThreadPoolExecutor(max_workers=max_threads) as executor:
        futures = {executor.submit(scan_port, ip, port, timeout): port for port in ports}
        scanned = 0
        for future in as_completed(futures):
            scanned += 1
            result = future.result()
            if result:
                open_ports.append(result)
                banner_part = f" | {result['banner']}" if result["banner"] else ""
                print(f"  [OPEN] {result['port']:>5}/tcp  {result['service']:<10}{banner_part}")

            if scanned % 500 == 0:
                print(f"  ... {scanned}/{len(ports)} ports checked")

    elapsed = time.time() - start
    open_ports.sort(key=lambda r: r["port"])

    print(f"\nScan finished in {elapsed:.2f}s — {len(open_ports)} open port(s) found.\n")
    return open_ports


def save_json(target: str, results: list[dict], path: str) -> None:
    payload = {
        "target": target,
        "scanned_at": datetime.now().isoformat(timespec="seconds"),
        "open_ports": results,
    }
    with open(path, "w") as f:
        json.dump(payload, f, indent=2)
    print(f"Results saved to {path}")


def main():
    parser = argparse.ArgumentParser(
        description="Multithreaded TCP port scanner with banner grabbing.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("target", help="Target IP address or hostname")
    parser.add_argument(
        "-p", "--ports", default="1-1024",
        help="Ports to scan: single (80), range (1-1000), or list (22,80,443). Default: 1-1024",
    )
    parser.add_argument(
        "-t", "--threads", type=int, default=100,
        help="Number of concurrent threads (default: 100)",
    )
    parser.add_argument(
        "--timeout", type=float, default=1.0,
        help="Socket timeout in seconds per port (default: 1.0)",
    )
    parser.add_argument(
        "--json", metavar="FILE",
        help="Save results to a JSON file",
    )

    args = parser.parse_args()

    try:
        ports = parse_ports(args.ports)
    except ValueError as e:
        print(f"[!] {e}")
        sys.exit(1)

    results = run_scan(args.target, ports, args.timeout, args.threads)

    if args.json:
        save_json(args.target, results, args.json)


if __name__ == "__main__":
    main()
