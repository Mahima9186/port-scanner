#!/usr/bin/env python3
"""
Port Scanner
------------
A simple TCP port scanner built with Python's socket module.

Features:
- Scans a target host for open TCP ports
- Checks common well-known service ports by default (or a custom range)
- Identifies the likely service running on each open port
- Handles exceptions (invalid hostnames, timeouts, permission errors)
- Reports results in a clean summary at the end
- Uses multithreading for faster scans
- Shows a progress bar while scanning
- Exports the scan results to CSV or JSON

Usage examples:
    python port_scanner.py example.com
    python port_scanner.py 192.168.1.1 --start 1 --end 1024
    python port_scanner.py example.com --ports 22,80,443,3306
    python port_scanner.py 127.0.0.1 --ports 80,443 --threads 8 --output results.csv
"""

import argparse
import csv
import json
import socket
import sys
import time
from concurrent.futures import as_completed, ThreadPoolExecutor
from datetime import datetime
from pathlib import Path

# A small map of common ports to their typical service names.
COMMON_PORTS = {
    20: "FTP-DATA", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 67: "DHCP", 68: "DHCP", 80: "HTTP", 110: "POP3",
    111: "RPCBind", 123: "NTP", 135: "MSRPC", 137: "NetBIOS-NS",
    138: "NetBIOS-DGM", 139: "NetBIOS-SSN", 143: "IMAP", 161: "SNMP",
    194: "IRC", 443: "HTTPS", 445: "SMB", 3306: "MySQL", 3389: "RDP",
    5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 8080: "HTTP-Proxy",
    8443: "HTTPS-Alt", 27017: "MongoDB"
}


def resolve_target(target):
    """Resolve a hostname to an IP address, with error handling."""
    try:
        return socket.gethostbyname(target)
    except socket.gaierror:
        print(f"[!] Error: Could not resolve hostname '{target}'. "
              f"Check the address and try again.")
        sys.exit(1)


def scan_port(ip, port, timeout=1.0):
    """Attempt a TCP connection to a single port."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            result = sock.connect_ex((ip, port))
            return result == 0
    except (socket.timeout, socket.error):
        return False


def get_service_name(port):
    """Return a friendly service name for a port, or 'Unknown'."""
    if port in COMMON_PORTS:
        return COMMON_PORTS[port]
    try:
        return socket.getservbyport(port)
    except OSError:
        return "Unknown"


def show_progress(current, total, open_count):
    """Display a simple ASCII progress bar."""
    percent = (current / total) * 100 if total else 100
    filled = int((current / total) * 40) if total else 40
    bar = "#" * filled + "-" * (40 - filled)
    sys.stdout.write(
        f"\r[{bar}] {current}/{total} ({percent:5.1f}%) | Open ports: {open_count}"
    )
    sys.stdout.flush()


def scan_range(ip, ports, timeout=1.0, workers=8):
    """
    Scan a list/range of ports on the given IP using threading.
    Returns a list of (port, service) tuples for open ports.
    """
    open_ports = []
    total = len(ports)
    completed = 0

    with ThreadPoolExecutor(max_workers=workers) as executor:
        future_to_port = {
            executor.submit(scan_port, ip, port, timeout): port for port in ports
        }

        for future in as_completed(future_to_port):
            port = future_to_port[future]
            is_open = future.result()
            completed += 1

            if is_open:
                service = get_service_name(port)
                open_ports.append((port, service))
                print(f"\r[+] Port {port:<6} OPEN   ({service})" + " " * 20)

            show_progress(completed, total, len(open_ports))

    print()
    return open_ports


def export_results(target, ip, ports, open_ports, elapsed, output_path):
    """Export port scanner results to CSV or JSON."""
    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)

    report = {
        "target": target,
        "resolved_ip": ip,
        "ports_scanned": len(ports),
        "open_ports": len(open_ports),
        "time_taken_seconds": round(elapsed, 2),
        "results": [
            {"port": port, "status": "open", "service": service}
            for port, service in open_ports
        ],
    }

    if output.suffix.lower() == ".json":
        with output.open("w", encoding="utf-8") as file:
            json.dump(report, file, indent=2)
        print(f"[*] Results exported to JSON: {output}")
    else:
        with output.open("w", newline="", encoding="utf-8") as file:
            writer = csv.writer(file)
            writer.writerow(["port", "status", "service"])
            for port, service in open_ports:
                writer.writerow([port, "open", service])
        print(f"[*] Results exported to CSV: {output}")


def parse_ports_arg(port_str):
    """Parse a comma-separated list of ports, e.g. '22,80,443'."""
    try:
        return sorted(set(int(p.strip()) for p in port_str.split(",")))
    except ValueError:
        print("[!] Error: --ports must be a comma-separated list of integers, "
              "e.g. --ports 22,80,443")
        sys.exit(1)


def main():
    parser = argparse.ArgumentParser(
        description="A simple Python TCP port scanner."
    )
    parser.add_argument("target", help="Hostname or IP address to scan")
    parser.add_argument("--start", type=int, default=1,
                         help="Start of port range (default: 1)")
    parser.add_argument("--end", type=int, default=1024,
                         help="End of port range (default: 1024)")
    parser.add_argument("--ports", type=str, default=None,
                         help="Comma-separated list of specific ports "
                              "(overrides --start/--end)")
    parser.add_argument("--timeout", type=float, default=1.0,
                         help="Socket timeout in seconds (default: 1.0)")
    parser.add_argument("--threads", type=int, default=8,
                         help="Number of worker threads to use (default: 8)")
    parser.add_argument("--output", type=str, default=None,
                         help="Export results to a CSV or JSON file")

    args = parser.parse_args()

    if args.threads < 1:
        print("[!] Error: --threads must be at least 1.")
        sys.exit(1)

    if args.ports:
        ports = parse_ports_arg(args.ports)
    else:
        if args.start < 1 or args.end > 65535 or args.start > args.end:
            print("[!] Error: Invalid port range. Must be within 1-65535 "
                  "and start <= end.")
            sys.exit(1)
        ports = list(range(args.start, args.end + 1))

    print("=" * 55)
    print(f" Port Scanner - Target: {args.target}")
    print("=" * 55)

    ip = resolve_target(args.target)
    print(f"[*] Resolved IP: {ip}")
    print(f"[*] Scanning {len(ports)} port(s) using {args.threads} thread(s) starting at "
          f"{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("-" * 55)

    start_time = time.time()

    try:
        open_ports = scan_range(ip, ports, timeout=args.timeout, workers=args.threads)
    except KeyboardInterrupt:
        print("\n[!] Scan interrupted by user. Exiting.")
        sys.exit(0)

    elapsed = time.time() - start_time

    print("-" * 55)
    print(" SCAN REPORT")
    print("-" * 55)
    print(f" Target:        {args.target} ({ip})")
    print(f" Ports scanned: {len(ports)}")
    print(f" Open ports:    {len(open_ports)}")
    print(f" Time taken:    {elapsed:.2f} seconds")
    print("-" * 55)

    if open_ports:
        print(f"{'PORT':<10}{'STATE':<10}{'SERVICE'}")
        for port, service in open_ports:
            print(f"{port:<10}{'open':<10}{service}")
    else:
        print(" No open ports found.")

    if args.output:
        export_results(args.target, ip, ports, open_ports, elapsed, args.output)

    print("=" * 55)


if __name__ == "__main__":
    main()
