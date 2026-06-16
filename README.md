# Port Scanner

A multithreaded TCP port scanner written in Python. Built to understand socket programming, concurrency, and how basic network reconnaissance tools work under the hood.

## Features

- Multithreaded scanning (configurable thread count) for fast results even on large port ranges
- Flexible port input: single ports, ranges (`1-1000`), comma lists (`22,80,443`), or combinations (`1-100,443,8000-8100`)
- Banner grabbing — attempts to read the first response from open ports (useful for quickly identifying running services)
- Known service name lookup for common ports (HTTP, SSH, FTP, MySQL, etc.)
- JSON export for saving and post-processing scan results
- Adjustable timeout per connection attempt, useful for scanning over slower or filtered networks

## Requirements

- Python 3.10+
- No external dependencies — uses only the standard library (`socket`, `argparse`, `concurrent.futures`)

## Usage

```bash
# Scan the default range (1-1024) on a target
python scanner.py 192.168.1.1

# Scan a specific range
python scanner.py example.com -p 1-1000

# Scan specific ports only
python scanner.py 10.0.0.5 -p 22,80,443,8080

# Full port range with more threads and a shorter timeout
python scanner.py 10.0.0.5 -p 1-65535 -t 200 --timeout 0.5

# Save results to a JSON file
python scanner.py 192.168.1.1 -p 1-1000 --json results.json
```

## Example output

```
Scanning 192.168.1.1 (192.168.1.1)
Ports: 1000 | Timeout: 1.0s | Threads: 100

  [OPEN]    22/tcp  SSH       | SSH-2.0-OpenSSH_8.9p1
  [OPEN]    80/tcp  HTTP
  [OPEN]   443/tcp  HTTPS

Scan finished in 4.32s — 3 open port(s) found.
```

## How it works

For each port, the scanner opens a raw TCP socket and attempts `connect_ex()`. A return value of `0` means the port accepted the connection (open). On success, it tries a short non-blocking read to grab any banner the service sends on connect — this is how tools fingerprint things like SSH versions or HTTP server headers without sending a full request.

Scanning is parallelized with `ThreadPoolExecutor` since each connection attempt spends most of its time waiting on the network, not on CPU — a textbook case for I/O-bound threading rather than multiprocessing.

## Legal note

Only scan systems you own or have explicit permission to test. Scanning networks without authorization may be illegal depending on your jurisdiction.

## Possible improvements

- UDP scanning support
- Async implementation with `asyncio` for even higher concurrency
- Service version fingerprinting beyond simple banner grabbing
- OS detection via TTL/TCP fingerprinting
