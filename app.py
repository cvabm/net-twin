#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
net-twin — local service discovery & digital-twin network map

Usage:
  python app.py
  python app.py --port 8765
  python app.py --scan-once   # CLI dump JSON, no server
"""

from __future__ import annotations

import argparse
import json
import sys
import threading
from pathlib import Path
from typing import Any, Optional

from fastapi import FastAPI, Query
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles

from scanner.engine import run_full_scan, run_quick_scan

ROOT = Path(__file__).resolve().parent
WEB = ROOT / "web"

app = FastAPI(title="net-twin", version="1.0.0")


def _json(data: Any, status_code: int = 200) -> Response:
    """UTF-8 JSON with ensure_ascii=False so Chinese is not \\uXXXX-only / mislabeled."""
    body = json.dumps(data, ensure_ascii=False, default=str).encode("utf-8")
    return Response(
        content=body,
        status_code=status_code,
        media_type="application/json; charset=utf-8",
    )

_lock = threading.Lock()
_cache: dict[str, Any] = {"data": None, "scanning": False, "error": None}


def _do_scan(full: bool = True, **kwargs: Any) -> dict[str, Any]:
    with _lock:
        _cache["scanning"] = True
        _cache["error"] = None
    try:
        data = run_full_scan(**kwargs) if full else run_quick_scan()
        with _lock:
            _cache["data"] = data
            _cache["scanning"] = False
        return data
    except Exception as e:
        with _lock:
            _cache["scanning"] = False
            _cache["error"] = str(e)
        raise


@app.get("/")
def index():
    # Explicit charset so CJK UI text is not misread by browsers
    return FileResponse(
        WEB / "index.html",
        media_type="text/html; charset=utf-8",
    )


@app.get("/api/health")
def health():
    return {"ok": True, "name": "net-twin"}


@app.get("/api/status")
def status():
    with _lock:
        return {
            "scanning": _cache["scanning"],
            "has_data": _cache["data"] is not None,
            "error": _cache["error"],
            "generated_at": (_cache["data"] or {}).get("generated_at"),
            "elapsed_s": (_cache["data"] or {}).get("elapsed_s"),
        }


@app.get("/api/scan")
def api_scan(
    full: bool = Query(True, description="Include LAN sweep"),
    lan: bool = Query(True),
    docker: bool = Query(True),
    shares: bool = Query(True),
    printers: bool = Query(True),
):
    try:
        data = _do_scan(
            full=full,
            lan=lan and full,
            docker=docker,
            shares=shares,
            printers=printers,
            http_probe=True,
        )
        return _json(data)
    except Exception as e:
        return _json({"error": str(e)}, status_code=500)


@app.get("/api/snapshot")
def snapshot():
    """Return last cached scan without re-scanning."""
    with _lock:
        if _cache["data"] is None:
            return _json(
                {"error": "no snapshot yet; call /api/scan first"}, status_code=404
            )
        return _json(_cache["data"])


@app.get("/api/panels")
def panels():
    """Lightweight view for the three-panel dashboard."""
    with _lock:
        data = _cache["data"]
    if not data:
        return _json({"error": "no snapshot yet"}, status_code=404)
    local = data.get("local") or {}
    return _json(
        {
            "generated_at": data.get("generated_at"),
            "host": data.get("host"),
            "stats": local.get("stats"),
            "listeners": local.get("listeners"),
            "outbound": local.get("outbound"),
            "processes_listening": local.get("processes_listening"),
            "remote_summary": local.get("remote_summary"),
            "docker": data.get("docker"),
            "shares": data.get("shares"),
            "printers": data.get("printers"),
            "lan": {
                "alive_hosts": (data.get("lan") or {}).get("alive_hosts"),
                "elapsed_s": (data.get("lan") or {}).get("elapsed_s"),
                "hosts": (data.get("lan") or {}).get("hosts"),
                "subnet_hints": (data.get("lan") or {}).get("subnet_hints"),
            },
            "http_banners": data.get("http_banners"),
            "topology_stats": (data.get("topology") or {}).get("stats"),
        }
    )


if WEB.is_dir():
    app.mount("/static", StaticFiles(directory=str(WEB)), name="static")


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="net-twin: local service map")
    parser.add_argument("--host", default="127.0.0.1", help="bind address")
    parser.add_argument("--port", type=int, default=8765, help="HTTP port")
    parser.add_argument(
        "--scan-once",
        action="store_true",
        help="run one scan to stdout JSON and exit",
    )
    parser.add_argument("--no-lan", action="store_true", help="skip LAN sweep")
    parser.add_argument("--quick", action="store_true", help="local-only quick scan")
    args = parser.parse_args(argv)

    if args.scan_once or args.quick:
        data = run_full_scan(lan=not args.no_lan and not args.quick)
        json.dump(data, sys.stdout, ensure_ascii=False, indent=2)
        print()
        return 0

    import uvicorn

    print(f"net-twin → http://{args.host}:{args.port}")
    print("  GET /           UI")
    print("  GET /api/scan   full scan (LAN included)")
    print("  GET /api/scan?full=false  quick local scan")
    uvicorn.run(app, host=args.host, port=args.port, log_level="info")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
