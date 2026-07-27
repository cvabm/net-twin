from __future__ import annotations

import concurrent.futures
import socket
import time
from typing import Any, Optional

from .common import cidr_hosts, label_port

# Ports worth probing on LAN hosts (keep small for speed)
LAN_PORTS = [
    22,
    80,
    135,
    139,
    443,
    445,
    554,
    631,
    1883,
    3306,
    3389,
    5000,
    5001,
    5900,
    8000,
    8080,
    8443,
    9000,
    32400,
]


def _probe_port(ip: str, port: int, timeout: float) -> Optional[dict[str, Any]]:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        t0 = time.perf_counter()
        rc = s.connect_ex((ip, port))
        ms = (time.perf_counter() - t0) * 1000
        s.close()
        if rc == 0:
            return {
                "port": port,
                "service": label_port(port),
                "latency_ms": round(ms, 1),
            }
    except OSError:
        pass
    return None


def _host_alive(ip: str, timeout: float) -> bool:
    """Cheap liveness: try a few common ports OR ICMP is unreliable without admin — use port probe."""
    for port in (445, 80, 135, 22, 443, 139):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(timeout)
            rc = s.connect_ex((ip, port))
            s.close()
            if rc == 0:
                return True
        except OSError:
            continue
    return False


def _scan_host(ip: str, ports: list[int], timeout: float) -> Optional[dict[str, Any]]:
    open_ports: list[dict[str, Any]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(32, len(ports))) as ex:
        futs = {ex.submit(_probe_port, ip, p, timeout): p for p in ports}
        for fut in concurrent.futures.as_completed(futs):
            r = fut.result()
            if r:
                open_ports.append(r)
    if not open_ports:
        return None
    open_ports.sort(key=lambda x: x["port"])
    hostname = None
    try:
        hostname = socket.gethostbyaddr(ip)[0]
    except OSError:
        pass
    return {
        "ip": ip,
        "hostname": hostname,
        "ports": open_ports,
        "services": [p["service"] for p in open_ports],
    }


def scan_lan(
    local_ips: list[str],
    *,
    ports: Optional[list[int]] = None,
    timeout: float = 0.25,
    max_hosts: int = 254,
    workers: int = 64,
) -> dict[str, Any]:
    """
    Scan /24 of each local non-loopback IP for open LAN_PORTS.
    Fast concurrent TCP connect scan (no nmap dependency).
    """
    ports = ports or LAN_PORTS
    targets: list[str] = []
    seen: set[str] = set()
    for lip in local_ips:
        if lip.startswith("127.") or lip.startswith("169.254."):
            # skip loopback & APIPA/link-local (noisy, rarely useful for LAN map)
            continue
        for h in cidr_hosts(lip):
            if h not in seen:
                seen.add(h)
                targets.append(h)
    targets = targets[:max_hosts]

    hosts: list[dict[str, Any]] = []
    t0 = time.perf_counter()
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        futs = [ex.submit(_scan_host, ip, ports, timeout) for ip in targets]
        for fut in concurrent.futures.as_completed(futs):
            try:
                r = fut.result()
                if r:
                    hosts.append(r)
            except Exception:
                continue
    hosts.sort(key=lambda x: tuple(int(p) for p in x["ip"].split(".")))
    elapsed = round(time.perf_counter() - t0, 2)
    return {
        "subnet_hints": list({".".join(ip.split(".")[:3]) + ".0/24" for ip in local_ips if not ip.startswith("127.")}),
        "scanned_hosts": len(targets),
        "alive_hosts": len(hosts),
        "ports_probed": ports,
        "timeout_s": timeout,
        "elapsed_s": elapsed,
        "hosts": hosts,
    }
