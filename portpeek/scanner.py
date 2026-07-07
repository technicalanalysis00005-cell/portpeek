"""Core port scanning engine."""

import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import List, Optional


# Well-known service names
SERVICE_MAP = {
    20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp",
    53: "dns", 67: "dhcp", 68: "dhcp", 69: "tftp", 80: "http",
    110: "pop3", 119: "nntp", 123: "ntp", 135: "msrpc", 137: "netbios-ns",
    138: "netbios-dgm", 139: "netbios-ssn", 143: "imap", 161: "snmp",
    162: "snmp-trap", 389: "ldap", 443: "https", 445: "microsoft-ds",
    465: "smtps", 514: "syslog", 515: "printer", 587: "submission",
    636: "ldaps", 993: "imaps", 995: "pop3s", 1080: "socks",
    1433: "ms-sql", 1434: "ms-sql-m", 1521: "oracle", 2049: "nfs",
    2082: "cpanel", 2083: "cpanel-ssl", 2086: "whm", 2087: "whm-ssl",
    2095: "webmail", 2096: "webmail-ssl", 2181: "zookeeper", 2222: "ssh-alt",
    3000: "dev-server", 3306: "mysql", 3389: "rdp", 4000: "icq",
    4443: "https-alt", 5000: "upnp", 5222: "xmpp", 5353: "mdns",
    5432: "postgresql", 5900: "vnc", 6379: "redis", 6443: "kubernetes",
    6667: "irc", 7001: "weblogic", 8000: "http-alt", 8008: "http-alt",
    8080: "http-proxy", 8081: "http-alt", 8082: "http-alt",
    8083: "http-alt", 8443: "https-alt", 8888: "http-alt",
    9000: "http-alt", 9090: "http-alt", 9200: "elasticsearch",
    9300: "elasticsearch", 9418: "git", 11211: "memcached",
    27017: "mongodb", 27018: "mongodb", 50000: "db2",
}

# Presets
PRESETS = {
    "web": [80, 443, 8080, 8443, 3000, 5000],
    "db": [3306, 5432, 27017, 6379, 1433],
    "mail": [25, 110, 143, 465, 587, 993, 995],
    "ssh": [22, 2222, 8022],
}


@dataclass
class PortResult:
    port: int
    state: str  # "open" or "closed"
    service: str = ""
    response_time: float = 0.0


@dataclass
class ScanResult:
    host: str
    ip: str
    ports: List[PortResult] = field(default_factory=list)
    scan_time: float = 0.0

    @property
    def open_ports(self) -> List[PortResult]:
        return [p for p in self.ports if p.state == "open"]

    @property
    def closed_ports(self) -> List[PortResult]:
        return [p for p in self.ports if p.state == "closed"]


def get_service_name(port: int) -> str:
    """Return known service name for port, or empty string."""
    return SERVICE_MAP.get(port, "")


def check_port(host: str, port: int, timeout: float = 2.0) -> PortResult:
    """Check if a single TCP port is open."""
    start = time.monotonic()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        result = sock.connect_ex((host, port))
        elapsed = time.monotonic() - start
        if result == 0:
            return PortResult(port=port, state="open",
                              service=get_service_name(port),
                              response_time=round(elapsed * 1000, 1))
        else:
            return PortResult(port=port, state="closed",
                              service=get_service_name(port),
                              response_time=round(elapsed * 1000, 1))
    except (socket.timeout, OSError):
        return PortResult(port=port, state="closed",
                          service=get_service_name(port))
    finally:
        sock.close()


def resolve_host(host: str) -> str:
    """Resolve hostname to IP address."""
    try:
        return socket.gethostbyname(host)
    except socket.gaierror:
        raise ValueError(f"Cannot resolve host: {host}")


def parse_port_range(port_range: str) -> List[int]:
    """Parse port range string like '1-1024' into list of ports."""
    if "-" in port_range:
        start, end = port_range.split("-", 1)
        start, end = int(start), int(end)
        if start < 1 or end > 65535 or start > end:
            raise ValueError(f"Invalid port range: {port_range}")
        return list(range(start, end + 1))
    return [int(port_range)]


def parse_ports(ports_str: str) -> List[int]:
    """Parse comma-separated ports string."""
    result = []
    for part in ports_str.split(","):
        part = part.strip()
        if "-" in part:
            result.extend(parse_port_range(part))
        else:
            port = int(part)
            if port < 1 or port > 65535:
                raise ValueError(f"Invalid port: {port}")
            result.append(port)
    return sorted(set(result))


def scan_ports(
    host: str,
    ports: List[int],
    threads: int = 100,
    timeout: float = 2.0,
) -> ScanResult:
    """Scan multiple ports concurrently."""
    ip = resolve_host(host)
    result = ScanResult(host=host, ip=ip)
    start = time.monotonic()

    with ThreadPoolExecutor(max_workers=min(threads, len(ports))) as executor:
        futures = {
            executor.submit(check_port, ip, port, timeout): port
            for port in ports
        }
        for future in as_completed(futures):
            result.ports.append(future.result())

    result.ports.sort(key=lambda p: p.port)
    result.scan_time = round(time.monotonic() - start, 2)
    return result
