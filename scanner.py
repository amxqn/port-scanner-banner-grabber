"""Multi-Threaded TCP Port Scanner & Service Banner Grabber.

For authorized security testing and educational lab environments ONLY.
Zero external dependencies — uses only the Python standard library.
"""

from __future__ import annotations

import argparse
import json
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed

COMMON_PORTS: dict[int, str] = {
    21: "FTP (unencrypted)",
    22: "SSH",
    23: "Telnet (insecure, unencrypted)",
    25: "SMTP",
    53: "DNS",
    80: "HTTP (unencrypted)",
    110: "POP3",
    139: "NetBIOS",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB (high-value target)",
    3306: "MySQL",
    3389: "RDP (high-value target)",
    5432: "PostgreSQL",
    8080: "HTTP-Alt",
}

RISKY_PORTS = {21, 23, 445, 3389}


def parse_ports(port_spec: str) -> list[int]:
    ports: set[int] = set()
    for part in port_spec.split(","):
        part = part.strip()
        if "-" in part:
            start_s, end_s = part.split("-", 1)
            start, end = int(start_s), int(end_s)
            if not (1 <= start <= end <= 65535):
                raise ValueError(f"Invalid port range: {part}")
            ports.update(range(start, end + 1))
        else:
            p = int(part)
            if not (1 <= p <= 65535):
                raise ValueError(f"Invalid port number: {p}")
            ports.add(p)
    return sorted(ports)


def grab_banner(sock: socket.socket) -> str:
    try:
        sock.settimeout(0.6)
        data = sock.recv(1024)
        return data.decode("utf-8", errors="ignore").strip().splitlines()[0][:80]
    except Exception:
        return ""


def scan_port(host: str, port: int, timeout: float = 0.5) -> dict | None:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            if sock.connect_ex((host, port)) == 0:
                banner = grab_banner(sock)
                return {
                    "port": port,
                    "service": COMMON_PORTS.get(port, "Unknown"),
                    "risky": port in RISKY_PORTS,
                    "banner": banner,
                }
    except OSError:
        return None
    return None


def scan_host(host: str, ports: list[int], timeout: float = 0.5, workers: int = 50) -> list[dict]:
    results: list[dict] = []
    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = {executor.submit(scan_port, host, p, timeout): p for p in ports}
        for future in as_completed(futures):
            result = future.result()
            if result:
                results.append(result)
    return sorted(results, key=lambda r: r["port"])


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Multi-threaded TCP port scanner with banner grabbing (authorized use only)."
    )
    parser.add_argument("target", help="Target IP address or hostname (e.g., 127.0.0.1).")
    parser.add_argument(
        "-p",
        "--ports",
        default=",".join(str(p) for p in COMMON_PORTS),
        help="Comma-separated ports or ranges (e.g., 22,80,443 or 1-1024).",
    )
    parser.add_argument("-t", "--timeout", type=float, default=0.5, help="Socket timeout in seconds.")
    parser.add_argument("-w", "--workers", type=int, default=50, help="Concurrent worker threads.")
    parser.add_argument("--json", action="store_true", help="Output scan results as JSON.")
    args = parser.parse_args()

    ports = parse_ports(args.ports)
    open_ports = scan_host(args.target, ports, timeout=args.timeout, workers=args.workers)

    if args.json:
        print(json.dumps({"target": args.target, "open_ports": open_ports}, indent=2))
        return

    print(f"=== Scan Results for {args.target} ({len(open_ports)} open) ===")
    if not open_ports:
        print("No open ports found in the specified range.")
        return

    for entry in open_ports:
        flag = " [RISKY]" if entry["risky"] else ""
        banner = f" | Banner: {entry['banner']}" if entry["banner"] else ""
        print(f"  OPEN {entry['port']:>5}/tcp — {entry['service']}{flag}{banner}")


if __name__ == "__main__":
    main()
