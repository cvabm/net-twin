from __future__ import annotations

import concurrent.futures
import time
from datetime import datetime, timezone
from typing import Any, Optional

from .common import get_hostname, get_local_ips
from .docker_scan import collect_docker
from .http_probe import probe_http_services
from .lan import scan_lan
from .local import collect_local
from .shares_printers import collect_network_shares_nearby, collect_printers, collect_shares
from .plain_language import build_plain_language
from .topology import build_topology


def run_full_scan(
    *,
    lan: bool = True,
    docker: bool = True,
    shares: bool = True,
    printers: bool = True,
    http_probe: bool = True,
    lan_timeout: float = 0.22,
    lan_workers: int = 80,
    include_udp: bool = True,
) -> dict[str, Any]:
    """Run all collectors and return a unified snapshot + topology."""
    t0 = time.perf_counter()
    hostname = get_hostname()
    ips = get_local_ips()

    # Local sockets first — needed for HTTP banner probe
    local = collect_local(include_udp=include_udp)

    docker_data: dict[str, Any] = {"available": False, "skipped": True}
    shares_data: dict[str, Any] = {"available": False, "skipped": True}
    nearby: dict[str, Any] = {"available": False, "skipped": True}
    printers_data: dict[str, Any] = {"available": False, "skipped": True}
    lan_data: dict[str, Any] = {"skipped": True, "hosts": []}
    http_data: list[dict[str, Any]] = []

    def job_docker():
        return collect_docker() if docker else docker_data

    def job_shares():
        return collect_shares() if shares else shares_data

    def job_nearby():
        return collect_network_shares_nearby() if shares else nearby

    def job_printers():
        return collect_printers() if printers else printers_data

    def job_lan():
        if not lan:
            return lan_data
        sweep_ips = [ip for ip in ips if not ip.startswith("169.254.")]
        return scan_lan(sweep_ips or ips, timeout=lan_timeout, workers=lan_workers)

    def job_http():
        if not http_probe:
            return []
        return probe_http_services(local.get("listeners") or [])

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
        f_docker = ex.submit(job_docker)
        f_shares = ex.submit(job_shares)
        f_nearby = ex.submit(job_nearby)
        f_printers = ex.submit(job_printers)
        f_lan = ex.submit(job_lan)
        f_http = ex.submit(job_http)
        docker_data = f_docker.result()
        shares_data = f_shares.result()
        nearby = f_nearby.result()
        printers_data = f_printers.result()
        lan_data = f_lan.result()
        http_data = f_http.result()

    scan: dict[str, Any] = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "elapsed_s": None,
        "host": {
            "hostname": hostname,
            "ips": ips,
        },
        "local": local,
        "docker": docker_data,
        "shares": shares_data,
        "smb_neighbors": nearby,
        "printers": printers_data,
        "lan": lan_data,
        "http_banners": http_data,
    }
    scan["topology"] = build_topology(scan)
    scan["plain"] = build_plain_language(scan)
    scan["elapsed_s"] = round(time.perf_counter() - t0, 2)
    return scan


def run_quick_scan() -> dict[str, Any]:
    """Local only — no LAN sweep (fast refresh for panels)."""
    return run_full_scan(
        lan=False,
        docker=True,
        shares=True,
        printers=True,
        http_probe=True,
    )
