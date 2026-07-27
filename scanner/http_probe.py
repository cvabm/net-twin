from __future__ import annotations

import concurrent.futures
import ssl
import urllib.error
import urllib.request
from typing import Any, Optional


def _fetch_title(url: str, timeout: float = 1.5) -> Optional[dict[str, Any]]:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "net-twin/1.0"},
            method="GET",
        )
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            status = getattr(resp, "status", 200)
            ctype = resp.headers.get("Content-Type", "")
            server = resp.headers.get("Server", "")
            raw = resp.read(8192)
            text = raw.decode("utf-8", errors="replace")
            title = None
            low = text.lower()
            if "<title" in low:
                try:
                    start = low.index("<title")
                    start = low.index(">", start) + 1
                    end = low.index("</title", start)
                    title = " ".join(text[start:end].split())[:120]
                except ValueError:
                    pass
            return {
                "url": url,
                "status": status,
                "server": server or None,
                "content_type": ctype or None,
                "title": title,
            }
    except Exception as e:
        return {"url": url, "error": str(e)[:120]}


def probe_http_services(listeners: list[dict[str, Any]], limit: int = 40) -> list[dict[str, Any]]:
    """
    For local listeners that look like HTTP, try to grab Server header / title.
    """
    candidates: list[str] = []
    httpish = {
        80,
        443,
        8000,
        8080,
        8443,
        8888,
        9000,
        9090,
        5000,
        5001,
        3000,
        32400,
        631,
    }
    for L in listeners:
        if L.get("proto") != "TCP":
            continue
        port = L.get("port")
        svc = (L.get("service") or "").upper()
        if port not in httpish and "HTTP" not in svc and "HTTPS" not in svc:
            continue
        ip = L.get("ip") or "127.0.0.1"
        if ip in ("0.0.0.0", "::"):
            ip = "127.0.0.1"
        # skip pure IPv6 for simplicity in probe
        if ":" in ip and not ip.startswith("127."):
            continue
        scheme = "https" if port in (443, 8443) or "HTTPS" in svc else "http"
        url = f"{scheme}://{ip}:{port}/"
        if url not in candidates:
            candidates.append(url)
        if len(candidates) >= limit:
            break

    results: list[dict[str, Any]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as ex:
        futs = [ex.submit(_fetch_title, u) for u in candidates]
        for fut in concurrent.futures.as_completed(futs):
            r = fut.result()
            if r:
                results.append(r)
    results.sort(key=lambda x: x.get("url") or "")
    return results
