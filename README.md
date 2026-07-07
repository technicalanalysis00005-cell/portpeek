# portpeek

Fast concurrent TCP port scanner CLI with service name detection.

## Features

- Concurrent scanning with configurable thread pool
- Service name detection for common ports
- JSON output for scripting/piping
- Scan single ports, ranges, or common presets
- Progress display during scans

## Install

```
pip install portpeek
```

Or run directly:
```
python -m portpeek --help
```

## Usage

```bash
# Scan common ports on a host
portpeek scan example.com

# Scan a port range
portpeek scan 192.168.1.1 --range 1-1024

# Scan specific ports
portpeek scan example.com --ports 22,80,443,8080

# JSON output
portpeek scan example.com --json

# Set concurrency (default: 100)
portpeek scan example.com --threads 200

# Scan common web ports
portpeek scan example.com --preset web
```

## Presets

| Preset | Ports |
|--------|-------|
| `web`  | 80, 443, 8080, 8443, 3000, 5000 |
| `db`   | 3306, 5432, 27017, 6379, 1433 |
| `mail` | 25, 110, 143, 465, 587, 993, 995 |
| `ssh`  | 22, 2222, 8022 |

## Output Example

```
Scanning example.com (93.184.216.34) ...

PORT    STATE   SERVICE
22      closed  ssh
80      open    http
443     open    https
3306    closed  mysql

Scan complete: 2/4 ports open (1.23s)
```

## License

MIT
