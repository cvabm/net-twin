from __future__ import annotations

import json
import os
import subprocess
from typing import Any, Optional
from urllib.error import URLError
from urllib.request import Request, urlopen


def _http_json(url: str, timeout: float = 2.0) -> Optional[Any]:
    try:
        req = Request(url, headers={"Accept": "application/json"})
        with urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8", errors="replace"))
    except (URLError, TimeoutError, OSError, json.JSONDecodeError, ValueError):
        return None


def _docker_cli(args: list[str], timeout: float = 5.0) -> Optional[str]:
    try:
        r = subprocess.run(
            ["docker", *args],
            capture_output=True,
            timeout=timeout,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
        if r.returncode != 0:
            return None
        from .win_encoding import decode_windows

        return decode_windows(r.stdout or b"")
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return None


def collect_docker() -> dict[str, Any]:
    """
    Discover Docker if available:
      - via `docker` CLI (most reliable on Windows Desktop)
      - optional TCP engine on 2375 (insecure, rare)
    """
    result: dict[str, Any] = {
        "available": False,
        "engine": None,
        "containers": [],
        "published_ports": [],
        "error": None,
    }

    # Prefer CLI
    out = _docker_cli(
        [
            "ps",
            "-a",
            "--format",
            "{{json .}}",
        ]
    )
    if out is not None:
        result["available"] = True
        result["engine"] = "docker-cli"
        containers = []
        published = []
        for line in out.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            # Ports field looks like: "0.0.0.0:8080->80/tcp, :::8080->80/tcp"
            ports_raw = row.get("Ports") or ""
            names = (row.get("Names") or "").strip()
            image = row.get("Image") or ""
            status = row.get("Status") or ""
            state = row.get("State") or ""
            cid = row.get("ID") or row.get("Id") or ""
            port_list = _parse_docker_ports(ports_raw)
            containers.append(
                {
                    "id": cid[:12] if cid else None,
                    "name": names,
                    "image": image,
                    "status": status,
                    "state": state,
                    "ports_raw": ports_raw,
                    "ports": port_list,
                }
            )
            for p in port_list:
                published.append(
                    {
                        "container": names,
                        "image": image,
                        "state": state,
                        **p,
                    }
                )
        result["containers"] = containers
        result["published_ports"] = published
        return result

    # Fallback: open Docker TCP API (if someone exposed it)
    for base in ("http://127.0.0.1:2375", "http://127.0.0.1:2376"):
        data = _http_json(f"{base}/containers/json?all=1")
        if isinstance(data, list):
            result["available"] = True
            result["engine"] = base
            containers = []
            published = []
            for row in data:
                names = ",".join(n.lstrip("/") for n in (row.get("Names") or []))
                ports = row.get("Ports") or []
                port_list = []
                for p in ports:
                    if p.get("PublicPort"):
                        port_list.append(
                            {
                                "host_ip": p.get("IP") or "0.0.0.0",
                                "host_port": p.get("PublicPort"),
                                "container_port": p.get("PrivatePort"),
                                "proto": (p.get("Type") or "tcp").upper(),
                            }
                        )
                containers.append(
                    {
                        "id": (row.get("Id") or "")[:12],
                        "name": names,
                        "image": row.get("Image"),
                        "status": row.get("Status"),
                        "state": row.get("State"),
                        "ports": port_list,
                    }
                )
                for p in port_list:
                    published.append({"container": names, "image": row.get("Image"), **p})
            result["containers"] = containers
            result["published_ports"] = published
            return result

    result["error"] = "Docker not found (CLI missing and no engine on 2375)"
    return result


def _parse_docker_ports(ports_raw: str) -> list[dict[str, Any]]:
    """Parse docker ps Ports string into structured list."""
    if not ports_raw or ports_raw.strip() == "":
        return []
    out: list[dict[str, Any]] = []
    seen: set[tuple] = set()
    # examples:
    # 0.0.0.0:8080->80/tcp
    # :::8080->80/tcp
    # 80/tcp
    for part in ports_raw.split(","):
        part = part.strip()
        if not part:
            continue
        host_ip = None
        host_port = None
        container_port = None
        proto = "TCP"
        if "->" in part:
            left, right = part.split("->", 1)
            left = left.strip()
            right = right.strip()
            if ":" in left:
                # 0.0.0.0:8080 or [::]:8080 simplified
                if left.count(":") == 1:
                    host_ip, hp = left.split(":")
                    try:
                        host_port = int(hp)
                    except ValueError:
                        host_port = None
                else:
                    # IPv6 style :::8080
                    try:
                        host_port = int(left.rsplit(":", 1)[-1])
                        host_ip = "::"
                    except ValueError:
                        pass
            if "/" in right:
                cp, proto = right.split("/", 1)
                proto = proto.upper()
                try:
                    container_port = int(cp)
                except ValueError:
                    container_port = None
            else:
                try:
                    container_port = int(right)
                except ValueError:
                    pass
        else:
            if "/" in part:
                cp, proto = part.split("/", 1)
                proto = proto.upper()
                try:
                    container_port = int(cp)
                except ValueError:
                    pass
        key = (host_ip, host_port, container_port, proto)
        if key in seen:
            continue
        seen.add(key)
        if host_port or container_port:
            out.append(
                {
                    "host_ip": host_ip,
                    "host_port": host_port,
                    "container_port": container_port,
                    "proto": proto,
                    "published": host_port is not None,
                }
            )
    return out
