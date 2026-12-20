# Port Scanner & Banner Grabber

A multi-threaded Python TCP port scanner with service identification, banner grabbing, and risky-port flagging (`FTP`, `Telnet`, `SMB`, `RDP`).

> ⚠️ **Ethical Use Disclaimer:** Only scan hosts, networks, and lab environments you own or have explicit written permission to test.

## Features
- Multi-threaded scanning using `concurrent.futures.ThreadPoolExecutor`.
- Custom port lists and ranges (e.g., `22,80,443` or `1-1024`).
- Basic service banner grabbing.
- Flags common high-risk ports.
- Optional `--json` output.

## Usage

```bash
# Scan common ports on localhost
python scanner.py 127.0.0.1

# Scan a custom port range
python scanner.py 127.0.0.1 -p 20-100 --json
```

## Running Tests

```bash
python -m unittest discover -s tests -v
```
