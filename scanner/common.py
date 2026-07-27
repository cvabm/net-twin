from __future__ import annotations

import socket
from typing import Optional

# Well-known ports → friendly service labels
COMMON_PORTS: dict[int, str] = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    135: "RPC",
    139: "NetBIOS",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    554: "RTSP",
    631: "IPP/Print",
    993: "IMAPS",
    995: "POP3S",
    1433: "MSSQL",
    1521: "Oracle",
    1883: "MQTT",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8000: "HTTP-alt",
    8080: "HTTP-proxy",
    8443: "HTTPS-alt",
    8888: "HTTP-alt",
    9000: "Sonar/HTTP",
    9090: "Prometheus/HTTP",
    9200: "Elasticsearch",
    9418: "Git",
    27017: "MongoDB",
    32400: "Plex",
    49152: "UPnP/dynamic",
    5000: "HTTP-dev",
    5001: "Synology/HTTP",
    7001: "WebLogic",
    7890: "Clash HTTP",
    7891: "Clash SOCKS",
    2375: "Docker",
    2376: "Docker TLS",
    6443: "K8s API",
    10250: "Kubelet",
}


def label_port(port: int, process_name: Optional[str] = None) -> str:
    base = COMMON_PORTS.get(port)
    if base:
        return base
    if process_name:
        return process_name
    return f"port-{port}"


def get_local_ips() -> list[str]:
    ips: list[str] = []
    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None, socket.AF_INET):
            ip = info[4][0]
            if ip and not ip.startswith("127.") and ip not in ips:
                ips.append(ip)
    except OSError:
        pass

    # Fallback: UDP "connect" trick to discover default route interface
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.5)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        if ip and not ip.startswith("127.") and ip not in ips:
            ips.insert(0, ip)
    except OSError:
        pass

    if not ips:
        ips.append("127.0.0.1")
    return ips


def get_hostname() -> str:
    try:
        return socket.gethostname() or "localhost"
    except OSError:
        return "localhost"


def cidr_hosts(ip: str) -> list[str]:
    """Assume /24 for a given IPv4 host address; skip network/broadcast and self."""
    parts = ip.split(".")
    if len(parts) != 4:
        return []
    try:
        base = [int(x) for x in parts]
        if any(x < 0 or x > 255 for x in base):
            return []
    except ValueError:
        return []

    self_ip = ip
    hosts: list[str] = []
    for i in range(1, 255):
        h = f"{base[0]}.{base[1]}.{base[2]}.{i}"
        if h != self_ip:
            hosts.append(h)
    return hosts
