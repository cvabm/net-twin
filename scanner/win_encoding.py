from __future__ import annotations

import locale
import os
import subprocess
from typing import Optional, Sequence


def decode_windows(data: bytes) -> str:
    """
    Decode console/tool output from Windows commands.

    Rules:
      1. Honor BOM (UTF-16 / UTF-8).
      2. If strict UTF-8 works, use it (PowerShell often emits UTF-8).
      3. Else try system ANSI / GBK / cp936 (net.exe, wmic, legacy tools).
    """
    if not data:
        return ""

    if data.startswith(b"\xff\xfe") or data.startswith(b"\xfe\xff"):
        return data.decode("utf-16", errors="replace")
    if data.startswith(b"\xef\xbb\xbf"):
        return data.decode("utf-8-sig", errors="replace")

    # Prefer strict UTF-8 when valid. Using GBK first would mojibake real UTF-8
    # Chinese into lookalikes like 瀵煎嚭… (classic UTF-8-read-as-GBK).
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        pass

    candidates: list[str] = []
    for enc in (
        locale.getpreferredencoding(False),
        "gbk",
        "cp936",
        "mbcs",
    ):
        if not enc:
            continue
        if enc.lower() not in {c.lower() for c in candidates}:
            candidates.append(enc)

    best: Optional[str] = None
    best_score = -10**9
    for enc in candidates:
        try:
            text = data.decode(enc)  # strict
        except (UnicodeDecodeError, LookupError):
            continue
        score = _score_decoded(text)
        if score > best_score:
            best_score = score
            best = text
    if best is not None:
        return best

    try:
        return data.decode("gbk", errors="replace")
    except LookupError:
        return data.decode("utf-8", errors="replace")


def _score_decoded(text: str) -> int:
    if not text:
        return 0
    bad = text.count("\ufffd")
    cjk = sum(1 for ch in text if "\u4e00" <= ch <= "\u9fff")
    ctrl = sum(1 for ch in text if ord(ch) < 32 and ch not in "\t\n\r")
    return cjk * 3 - bad * 20 - ctrl * 5


def run_capture(
    cmd: Sequence[str],
    *,
    timeout: float = 8.0,
    env: Optional[dict] = None,
) -> str:
    """Run a command, capture stdout+stderr, decode with Windows-aware encoding."""
    try:
        run_env = None
        if env is not None:
            run_env = {**os.environ, **env}
        r = subprocess.run(
            list(cmd),
            capture_output=True,
            timeout=timeout,
            env=run_env,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
        raw = (r.stdout or b"") + (r.stderr or b"")
        return decode_windows(raw)
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return ""
