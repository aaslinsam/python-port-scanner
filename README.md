# Python Port Scanner

A multithreaded TCP connect scanner. Python 3.8+ standard library, no dependencies.

**Only scan hosts you own or have permission to test.**

## Usage

```bash
python port_scanner.py 127.0.0.1                        # ports 1-1024
python port_scanner.py 192.168.1.1 -p 22,80,8000-8100   # chosen ports
python port_scanner.py 192.168.1.1 -p 1-65535 -t 0.5    # shorter timeout
```

It lists open ports with their usual service name, then counts the rest:
`closed` means the host refused the connection, `no response` means it timed out or was unreachable (often a firewall).
Service names come from the port number, not from probing the service.

On Windows, refused connections take about 2 seconds to report, so closed ports show as `no response` with the default timeout. Use `-t 3` to tell them apart.

## Tests

```bash
python -m unittest -v
```
