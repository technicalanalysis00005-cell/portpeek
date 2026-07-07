"""Command-line interface for portpeek."""

import argparse
import json
import sys

from . import __version__
from .scanner import PRESETS, scan_ports, parse_ports, parse_port_range


def format_table(result):
    """Format scan results as a table."""
    lines = []
    lines.append(f"\nScanning {result.host} ({result.ip}) ...\n")
    lines.append(f"{"PORT":<8}{"STATE":<8}{"SERVICE":<16}{"RESP(ms)":<10}")
    lines.append("-" * 42)

    for p in result.ports:
        state_color = "\033[32m" if p.state == "open" else "\033[31m"
        reset = "\033[0m"
        resp = f"{p.response_time}" if p.response_time else "-"
        lines.append(
            f"{p.port:<8}{state_color}{p.state:<8}{reset}"
            f"{p.service:<16}{resp:<10}"
        )

    open_count = len(result.open_ports)
    total = len(result.ports)
    lines.append(
        f"\nScan complete: {open_count}/{total} ports open "
        f"({result.scan_time}s)"
    )
    return "\n".join(lines)


def format_json(result):
    """Format scan results as JSON."""
    data = {
        "host": result.host,
        "ip": result.ip,
        "scan_time": result.scan_time,
        "open_ports": [p.port for p in result.open_ports],
        "total_open": len(result.open_ports),
        "total_scanned": len(result.ports),
        "ports": [
            {
                "port": p.port,
                "state": p.state,
                "service": p.service,
                "response_ms": p.response_time,
            }
            for p in result.ports
        ],
    }
    return json.dumps(data, indent=2)


def cmd_scan(args):
    """Execute port scan."""
    # Determine ports to scan
    if args.preset:
        preset = args.preset.lower()
        if preset not in PRESETS:
            print(f"Unknown preset: {preset}. Available: {', '.join(PRESETS)}",
                  file=sys.stderr)
            sys.exit(1)
        ports = PRESETS[preset]
    elif args.ports:
        ports = parse_ports(args.ports)
    elif args.range:
        ports = parse_port_range(args.range)
    else:
        # Default: common ports
        ports = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 993, 995,
                 1433, 3306, 3389, 5432, 5900, 6379, 8080, 8443]

    # Resolve and scan
    try:
        result = scan_ports(
            args.host,
            ports,
            threads=args.threads,
            timeout=args.timeout,
        )
    except ValueError as e:
        print(f"Error: {e}", file=sys.stderr)
        sys.exit(1)

    # Output
    if args.json:
        print(format_json(result))
    else:
        print(format_table(result))

    # Exit code: 0 if any open, 1 if none
    sys.exit(0 if result.open_ports else 1)


def cmd_presets(args):
    """List available presets."""
    for name, ports in PRESETS.items():
        port_str = ", ".join(str(p) for p in ports)
        print(f"  {name:<8} {port_str}")


def main():
    parser = argparse.ArgumentParser(
        prog="portpeek",
        description="Fast concurrent TCP port scanner with service detection.",
    )
    parser.add_argument(
        "--version", action="version", version=f"portpeek {__version__}"
    )

    subparsers = parser.add_subparsers(dest="command", help="command")

    # scan subcommand
    scan_parser = subparsers.add_parser("scan", help="Scan ports on a host")
    scan_parser.add_argument("host", help="Target hostname or IP")
    scan_parser.add_argument(
        "-p", "--ports", help="Ports to scan (e.g., 22,80,443 or 1-1024)"
    )
    scan_parser.add_argument(
        "-r", "--range", help="Port range (e.g., 1-1024)"
    )
    scan_parser.add_argument(
        "--preset", help="Use a preset (web, db, mail, ssh)"
    )
    scan_parser.add_argument(
        "-t", "--threads", type=int, default=100,
        help="Concurrent threads (default: 100)"
    )
    scan_parser.add_argument(
        "--timeout", type=float, default=2.0,
        help="Connection timeout in seconds (default: 2.0)"
    )
    scan_parser.add_argument(
        "--json", action="store_true", help="Output as JSON"
    )

    # presets subcommand
    subparsers.add_parser("presets", help="List available presets")

    args = parser.parse_args()

    if args.command == "scan":
        cmd_scan(args)
    elif args.command == "presets":
        cmd_presets(args)
    else:
        parser.print_help()
        sys.exit(1)


if __name__ == "__main__":
    main()
