# Port Scanner

A simple, dependency-free TCP port scanner written in Python 3.

## Features

- Scans a target host for **open TCP ports**
- Identifies common services (HTTP, SSH, FTP, etc.) on each open port
- Supports **custom port ranges** (`--start` / `--end`) or a **specific list** (`--ports`)
- Adjustable socket **timeout** per port
- Uses **multithreading** for faster scanning
- Shows a **progress bar** while scanning
- Exports the result to **CSV** or **JSON** with `--output`
- Clean summary report at the end
- No external libraries required — uses Python's built-in `socket` and `concurrent.futures`

## Requirements

- Python 3.6 or higher

## Usage

```bash
# Scan well-known ports (1–1024) on a target
python port_scanner.py 127.0.0.1

# Scan a specific list of ports
python port_scanner.py 127.0.0.1 --ports 22,80,443,8080

# Scan a custom range with a faster timeout
python port_scanner.py 192.168.1.1 --start 1 --end 500 --timeout 0.5

# Scan a hostname
python port_scanner.py example.com --ports 80,443

# Use multiple threads and export results to CSV
python port_scanner.py 127.0.0.1 --ports 80,443 --threads 8 --output results.csv

# Export to JSON
python port_scanner.py 127.0.0.1 --ports 80,443 --output results.json
```

## Arguments

| Argument    | Description                                        | Default  |
|-------------|----------------------------------------------------|----------|
| `target`    | Hostname or IP address to scan (required)          | —        |
| `--start`   | Start of port range                                | `1`      |
| `--end`     | End of port range                                  | `1024`   |
| `--ports`   | Comma-separated specific ports (overrides range)   | —        |
| `--timeout` | Socket timeout per port in seconds                 | `1.0`    |
| `--threads` | Number of scanning threads                         | `8`      |
| `--output`  | Save results to `CSV` or `JSON`                    | —        |

## Example Output

```
=======================================================
 Port Scanner - Target: 127.0.0.1
=======================================================
[*] Resolved IP: 127.0.0.1
[*] Scanning 4 port(s) using 8 thread(s) starting at 2026-07-16 15:20:00
-------------------------------------------------------
[+] Port 80     OPEN   (HTTP)
[+] Port 8080   OPEN   (HTTP-Proxy)

-------------------------------------------------------
 SCAN REPORT
-------------------------------------------------------
 Target:        127.0.0.1 (127.0.0.1)
 Ports scanned: 4
 Open ports:    2
 Time taken:    2.01 seconds
-------------------------------------------------------
PORT      STATE     SERVICE
80        open      HTTP
8080      open      HTTP-Proxy
=======================================================
```

## Demo
![Port Scanner Demo](demo.png)

## Disclaimer

Only scan hosts you own or have explicit permission to scan.
Unauthorized port scanning may be illegal in your jurisdiction.

