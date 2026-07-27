from __future__ import annotations

import json
import os
from typing import Any

from .win_encoding import run_capture


def collect_shares() -> dict[str, Any]:
    """Local SMB shares via `net share` (Windows)."""
    result: dict[str, Any] = {"available": False, "shares": [], "raw_error": None}
    if os.name != "nt":
        result["raw_error"] = "net share only on Windows"
        return result

    out = run_capture(["net", "share"], timeout=8.0)
    if not out.strip():
        result["raw_error"] = "net share returned empty (permission?)"
        return result

    result["available"] = True
    shares = []
    lines = out.splitlines()
    started = False
    for line in lines:
        if set(line.strip()) == {"-"} or line.strip().startswith("---"):
            started = True
            continue
        if not started:
            continue
        if not line.strip():
            continue
        if "command completed" in line.lower() or "命令成功" in line:
            break
        parts = line.split()
        if len(parts) < 2:
            continue
        name = parts[0]
        path = parts[1] if len(parts) > 1 else ""
        remark = " ".join(parts[2:]) if len(parts) > 2 else ""
        shares.append(
            {
                "name": name,
                "path": path
                if (":" in path or path.startswith("\\\\") or path.startswith("/"))
                else "",
                "remark": remark,
                "admin": name.endswith("$"),
            }
        )
    result["shares"] = shares
    return result


def collect_printers() -> dict[str, Any]:
    """Local printers via PowerShell (UTF-8 forced) / wmic fallback."""
    result: dict[str, Any] = {"available": False, "printers": [], "raw_error": None}
    if os.name != "nt":
        result["raw_error"] = "printer enum only implemented for Windows"
        return result

    # Force PowerShell pipeline to UTF-8 so CJK names/drivers survive.
    ps = r"""
$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
$OutputEncoding = [Console]::OutputEncoding
Get-CimInstance Win32_Printer |
  Select-Object Name,ShareName,PortName,DriverName,Shared,Network,Default,WorkOffline |
  ConvertTo-Json -Compress
"""
    out = run_capture(
        [
            "powershell",
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            ps,
        ],
        timeout=15.0,
    ).strip()

    # Strip UTF-8 BOM if present after decode
    if out.startswith("\ufeff"):
        out = out.lstrip("\ufeff")

    if out:
        try:
            data = json.loads(out)
            if isinstance(data, dict):
                data = [data]
            printers = []
            for p in data or []:
                printers.append(
                    {
                        "name": p.get("Name"),
                        "share_name": p.get("ShareName"),
                        "port": p.get("PortName"),
                        "driver": p.get("DriverName"),
                        "shared": bool(p.get("Shared")),
                        "network": bool(p.get("Network")),
                        "default": bool(p.get("Default")),
                        "offline": bool(p.get("WorkOffline")),
                    }
                )
            result["available"] = True
            result["printers"] = printers
            return result
        except Exception as e:
            result["raw_error"] = f"parse failed: {e}"

    # Fallback: wmic (ANSI/GBK on Chinese Windows)
    out2 = run_capture(
        ["wmic", "printer", "get", "Name,ShareName,PortName,Shared", "/format:csv"],
        timeout=12.0,
    )
    if out2.strip():
        result["available"] = True
        printers = []
        for line in out2.splitlines():
            line = line.strip()
            if not line or line.lower().startswith("node,"):
                continue
            cols = [c.strip() for c in line.split(",")]
            if len(cols) >= 5:
                printers.append(
                    {
                        "name": cols[1] if len(cols) > 1 else None,
                        "port": cols[2] if len(cols) > 2 else None,
                        "share_name": cols[3] if len(cols) > 3 else None,
                        "shared": (cols[4] if len(cols) > 4 else "").lower()
                        in ("true", "1", "yes"),
                    }
                )
        result["printers"] = [p for p in printers if p.get("name")]
        return result

    if not result["raw_error"]:
        result["raw_error"] = "could not enumerate printers"
    return result


def collect_network_shares_nearby() -> dict[str, Any]:
    """Nearby computers via `net view` (may be empty if browser service off)."""
    result: dict[str, Any] = {"available": False, "hosts": [], "raw_error": None}
    if os.name != "nt":
        return result
    out = run_capture(["net", "view"], timeout=4.0)
    if not out.strip():
        result["raw_error"] = "net view empty"
        return result
    hosts = []
    for line in out.splitlines():
        line = line.strip()
        if line.startswith("\\\\"):
            name = line.split()[0].lstrip("\\")
            hosts.append({"name": name})
    result["available"] = True
    result["hosts"] = hosts
    return result
