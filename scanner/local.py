from __future__ import annotations

import socket
from collections import defaultdict
from typing import Any, Optional

import psutil

from .common import label_port


def _proc_map() -> dict[int, dict[str, Any]]:
    """pid → basic process info."""
    out: dict[int, dict[str, Any]] = {}
    for p in psutil.process_iter(["pid", "name", "username", "exe", "cmdline"]):
        try:
            info = p.info
            out[info["pid"]] = {
                "pid": info["pid"],
                "name": info.get("name") or "?",
                "username": info.get("username"),
                "exe": info.get("exe"),
                "cmdline": " ".join(info.get("cmdline") or [])[:300] or None,
            }
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    return out


def _is_loopback(ip: Optional[str]) -> bool:
    """True only for real loopback (NOT 0.0.0.0 / :: which mean all interfaces)."""
    if not ip:
        return False
    return ip in ("127.0.0.1", "::1") or ip.startswith("127.")


def _is_unspecified(ip: Optional[str]) -> bool:
    """Bind-all addresses: reachable from non-loopback interfaces."""
    return ip in (None, "", "0.0.0.0", "::", "*")


def collect_local(include_udp: bool = True) -> dict[str, Any]:
    """
    Collect:
      - listening sockets (TCP + optional UDP)
      - established outbound connections
      - process ↔ port mapping
    """
    procs = _proc_map()
    kind = "inet"  # tcp + udp ipv4/ipv6 via psutil

    listeners: list[dict[str, Any]] = []
    outbound: list[dict[str, Any]] = []
    seen_listen: set[tuple] = set()
    seen_out: set[tuple] = set()

    try:
        conns = psutil.net_connections(kind=kind)
    except (psutil.AccessDenied, PermissionError):
        # Fall back to current-process only if elevated rights missing
        conns = psutil.Process().net_connections(kind=kind)

    for c in conns:
        try:
            laddr = c.laddr
            raddr = c.raddr
            status = (c.status or "").upper()
            pid = c.pid
            family = "IPv6" if c.family == socket.AF_INET6 else "IPv4"
            # psutil: SOCK_STREAM=1, SOCK_DGRAM=2
            proto = "UDP" if c.type == socket.SOCK_DGRAM else "TCP"
            if proto == "UDP" and not include_udp:
                continue

            lip = getattr(laddr, "ip", None) if laddr else None
            lport = getattr(laddr, "port", None) if laddr else None
            rip = getattr(raddr, "ip", None) if raddr else None
            rport = getattr(raddr, "port", None) if raddr else None

            proc = procs.get(pid) if pid else None
            pname = proc["name"] if proc else None

            # Listening
            is_listen = proto == "UDP" or status == "LISTEN"
            if is_listen and lport is not None:
                key = (proto, lip or "*", lport, pid)
                if key not in seen_listen:
                    seen_listen.add(key)
                    loopback_only = bool(lip and _is_loopback(lip))
                    # exposed = bound on all-if or a non-loopback address
                    exposed = (not loopback_only) and (
                        _is_unspecified(lip) or bool(lip and not _is_loopback(lip))
                    )
                    listeners.append(
                        {
                            "proto": proto,
                            "family": family,
                            "ip": lip or "0.0.0.0",
                            "port": lport,
                            "status": status or "LISTEN",
                            "pid": pid,
                            "process": pname,
                            "process_info": proc,
                            "service": label_port(lport, pname),
                            "loopback_only": loopback_only,
                            "exposed": exposed,
                        }
                    )

            # Established outbound (or any non-listen with remote)
            if (
                proto == "TCP"
                and status == "ESTABLISHED"
                and rip
                and rport
                and not _is_loopback(rip)
            ):
                key = (lip, lport, rip, rport, pid)
                if key not in seen_out:
                    seen_out.add(key)
                    outbound.append(
                        {
                            "proto": proto,
                            "local_ip": lip,
                            "local_port": lport,
                            "remote_ip": rip,
                            "remote_port": rport,
                            "remote_service": label_port(rport),
                            "status": status,
                            "pid": pid,
                            "process": pname,
                            "process_info": proc,
                        }
                    )
        except (psutil.NoSuchProcess, psutil.AccessDenied, AttributeError):
            continue

    listeners.sort(key=lambda x: (x["port"], x["proto"], x.get("ip") or ""))
    outbound.sort(key=lambda x: (x.get("process") or "", x.get("remote_ip") or ""))

    # Process summary: which processes own which listen ports
    by_proc: dict[str, dict[str, Any]] = {}
    for L in listeners:
        key = f"{L.get('process') or 'unknown'}:{L.get('pid') or 0}"
        if key not in by_proc:
            by_proc[key] = {
                "name": L.get("process") or "unknown",
                "pid": L.get("pid"),
                "ports": [],
                "info": L.get("process_info"),
            }
        by_proc[key]["ports"].append(
            {
                "proto": L["proto"],
                "ip": L["ip"],
                "port": L["port"],
                "service": L["service"],
                "exposed": L["exposed"],
                "loopback_only": L["loopback_only"],
            }
        )

    # Outbound aggregation by remote IP
    remote_agg: dict[str, dict[str, Any]] = defaultdict(
        lambda: {"ip": "", "connections": 0, "ports": set(), "processes": set()}
    )
    for o in outbound:
        ip = o["remote_ip"]
        remote_agg[ip]["ip"] = ip
        remote_agg[ip]["connections"] += 1
        remote_agg[ip]["ports"].add(o["remote_port"])
        if o.get("process"):
            remote_agg[ip]["processes"].add(o["process"])

    remotes = []
    for v in remote_agg.values():
        remotes.append(
            {
                "ip": v["ip"],
                "connections": v["connections"],
                "ports": sorted(v["ports"])[:20],
                "processes": sorted(v["processes"])[:10],
            }
        )
    remotes.sort(key=lambda x: -x["connections"])

    return {
        "listeners": listeners,
        "outbound": outbound,
        "processes_listening": list(by_proc.values()),
        "remote_summary": remotes,
        "stats": {
            "listen_count": len(listeners),
            "exposed_count": sum(1 for L in listeners if L["exposed"]),
            "loopback_count": sum(1 for L in listeners if L["loopback_only"]),
            "outbound_count": len(outbound),
            "process_count": len(by_proc),
            "remote_host_count": len(remotes),
        },
    }
