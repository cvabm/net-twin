#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
net-twin desktop GUI (customtkinter)

Usage:
  python gui_app.py
  python gui_app.py --full   # start with full LAN scan
"""

from __future__ import annotations

import argparse
import queue
import sys
import threading
import tkinter as tk
from datetime import datetime
from tkinter import ttk
from typing import Any, Optional

import customtkinter as ctk

from scanner.engine import run_full_scan

# appearance — light theme
ctk.set_appearance_mode("light")
ctk.set_default_color_theme("blue")

# level → (card_bg, accent, label_text)
LEVEL_COLOR = {
    "risk": ("#fdecee", "#d64550", "#b42318"),
    "watch": ("#fff7e6", "#d48806", "#9a6700"),
    "info": ("#e8f7f5", "#0d9488", "#0f766e"),
    "ok": ("#eaf8ef", "#16a34a", "#15803d"),
}


def _ts() -> str:
    return datetime.now().strftime("%H:%M:%S")


class NetTwinApp(ctk.CTk):
    def __init__(self, start_full: bool = False) -> None:
        super().__init__()
        self.title("net-twin · 本机体检（人话版）")
        self.geometry("1100x720")
        self.minsize(900, 600)
        self.configure(fg_color="#f4f6fa")

        self._scan_q: queue.Queue = queue.Queue()
        self._scanning = False
        self._data: Optional[dict[str, Any]] = None
        self._start_full = start_full

        self._build()
        self.after(200, self._poll_queue)
        # auto scan on start
        self.after(400, lambda: self.start_scan(full=self._start_full))

    # ------------------------------------------------------------------ UI
    def _build(self) -> None:
        # top bar
        top = ctk.CTkFrame(self, fg_color="transparent")
        top.pack(fill="x", padx=16, pady=(14, 6))

        title_box = ctk.CTkFrame(top, fg_color="transparent")
        title_box.pack(side="left")
        ctk.CTkLabel(
            title_box,
            text="net-twin",
            font=ctk.CTkFont(size=22, weight="bold"),
            text_color="#1f2937",
        ).pack(anchor="w")
        ctk.CTkLabel(
            title_box,
            text="用人话看：这台电脑对外开了啥、要不要管",
            text_color="#6b7280",
            font=ctk.CTkFont(size=13),
        ).pack(anchor="w")

        btns = ctk.CTkFrame(top, fg_color="transparent")
        btns.pack(side="right")
        self.btn_quick = ctk.CTkButton(
            btns,
            text="刷新本机",
            width=110,
            fg_color="#e5e7eb",
            hover_color="#d1d5db",
            text_color="#1f2937",
            command=lambda: self.start_scan(False),
        )
        self.btn_quick.pack(side="left", padx=6)
        self.btn_full = ctk.CTkButton(
            btns,
            text="完整扫描（含局域网）",
            width=160,
            fg_color="#0d9488",
            hover_color="#0f766e",
            text_color="#ffffff",
            command=lambda: self.start_scan(True),
        )
        self.btn_full.pack(side="left", padx=6)

        self.status = ctk.CTkLabel(
            self,
            text="就绪",
            anchor="w",
            text_color="#6b7280",
            font=ctk.CTkFont(size=12),
        )
        self.status.pack(fill="x", padx=18, pady=(0, 6))

        # main tabs: 人话 | 详细
        self.tabs = ctk.CTkTabview(
            self,
            fg_color="#ffffff",
            segmented_button_fg_color="#e5e7eb",
            segmented_button_selected_color="#2563eb",
            segmented_button_selected_hover_color="#1d4ed8",
            segmented_button_unselected_color="#e5e7eb",
            segmented_button_unselected_hover_color="#d1d5db",
            text_color="#1f2937",
        )
        self.tabs.pack(fill="both", expand=True, padx=14, pady=(0, 14))
        self.tab_plain = self.tabs.add("人话结论")
        self.tab_ports = self.tabs.add("端口")
        self.tab_proc = self.tabs.add("进程")
        self.tab_out = self.tabs.add("出网")
        self.tab_lan = self.tabs.add("局域网")
        self.tab_extra = self.tabs.add("共享/打印/Docker")

        # --- plain tab ---
        self.plain_scroll = ctk.CTkScrollableFrame(
            self.tab_plain, fg_color="transparent", scrollbar_button_color="#c5cbd6"
        )
        self.plain_scroll.pack(fill="both", expand=True)

        self.hero = ctk.CTkFrame(
            self.plain_scroll, corner_radius=12, fg_color="#ffffff", border_width=1, border_color="#e5e7eb"
        )
        self.hero.pack(fill="x", pady=(4, 10))
        self.hero_grade = ctk.CTkLabel(self.hero, text="", font=ctk.CTkFont(size=12))
        self.hero_grade.pack(anchor="w", padx=16, pady=(14, 0))
        self.hero_title = ctk.CTkLabel(
            self.hero,
            text="还没有结果",
            font=ctk.CTkFont(size=18, weight="bold"),
            text_color="#111827",
            wraplength=1000,
            justify="left",
        )
        self.hero_title.pack(anchor="w", padx=16, pady=(6, 4))
        self.hero_summary = ctk.CTkLabel(
            self.hero,
            text='点右上角「刷新本机」或「完整扫描」开始。',
            font=ctk.CTkFont(size=13),
            text_color="#4b5563",
            wraplength=1000,
            justify="left",
        )
        self.hero_summary.pack(anchor="w", padx=16, pady=(0, 6))
        self.hero_meta = ctk.CTkLabel(
            self.hero, text="", font=ctk.CTkFont(size=12), text_color="#6b7280"
        )
        self.hero_meta.pack(anchor="w", padx=16, pady=(0, 8))
        self.hero_counts = ctk.CTkLabel(
            self.hero, text="", font=ctk.CTkFont(size=12), text_color="#6b7280"
        )
        self.hero_counts.pack(anchor="w", padx=16, pady=(0, 14))

        self.minute_box = ctk.CTkFrame(
            self.plain_scroll,
            corner_radius=12,
            fg_color="#ffffff",
            border_width=1,
            border_color="#e5e7eb",
        )
        self.minute_box.pack(fill="x", pady=(0, 10))
        ctk.CTkLabel(
            self.minute_box,
            text="一分钟读懂",
            font=ctk.CTkFont(size=14, weight="bold"),
            text_color="#111827",
        ).pack(anchor="w", padx=14, pady=(12, 4))
        self.minute_text = ctk.CTkLabel(
            self.minute_box,
            text="",
            font=ctk.CTkFont(size=13),
            text_color="#374151",
            justify="left",
            wraplength=1000,
            anchor="w",
        )
        self.minute_text.pack(fill="x", padx=14, pady=(0, 12))

        ctk.CTkLabel(
            self.plain_scroll,
            text="逐条说明（红/黄优先看）",
            font=ctk.CTkFont(size=14, weight="bold"),
            text_color="#111827",
        ).pack(anchor="w", pady=(4, 6))
        self.findings_frame = ctk.CTkFrame(self.plain_scroll, fg_color="transparent")
        self.findings_frame.pack(fill="x")

        ctk.CTkLabel(
            self.plain_scroll,
            text="局域网可能碰到的服务",
            font=ctk.CTkFont(size=14, weight="bold"),
            text_color="#111827",
        ).pack(anchor="w", pady=(12, 6))
        self.exposed_frame = ctk.CTkFrame(self.plain_scroll, fg_color="transparent")
        self.exposed_frame.pack(fill="x", pady=(0, 12))

        # --- detail tables ---
        self.tree_ports = self._make_tree(
            self.tab_ports,
            ("port", "proto", "ip", "service", "process", "pid", "who"),
            ("端口", "协议", "绑定", "服务", "进程", "PID", "谁能连"),
            (70, 60, 120, 120, 160, 70, 100),
        )
        self.tree_proc = self._make_tree(
            self.tab_proc,
            ("name", "pid", "ports", "path"),
            ("进程", "PID", "端口", "路径"),
            (160, 70, 220, 400),
        )
        self.tree_out = self._make_tree(
            self.tab_out,
            ("process", "pid", "local", "remote", "svc"),
            ("进程", "PID", "本地", "远端", "远端服务"),
            (140, 70, 160, 180, 120),
        )
        self.tree_lan = self._make_tree(
            self.tab_lan,
            ("ip", "host", "services"),
            ("IP", "主机名", "开放服务"),
            (140, 180, 500),
        )
        self.tree_extra = self._make_tree(
            self.tab_extra,
            ("kind", "name", "detail", "note"),
            ("类型", "名称", "详情", "备注"),
            (100, 200, 320, 260),
        )

    def _make_tree(
        self,
        parent: ctk.CTkFrame,
        columns: tuple[str, ...],
        headings: tuple[str, ...],
        widths: tuple[int, ...],
    ) -> ttk.Treeview:
        wrap = ctk.CTkFrame(parent, fg_color="transparent")
        wrap.pack(fill="both", expand=True, padx=4, pady=4)

        style = ttk.Style()
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure(
            "NetTwin.Treeview",
            background="#ffffff",
            foreground="#1f2937",
            fieldbackground="#ffffff",
            rowheight=26,
            borderwidth=0,
            font=("Segoe UI", 10),
        )
        style.configure(
            "NetTwin.Treeview.Heading",
            background="#f3f4f6",
            foreground="#4b5563",
            relief="flat",
            font=("Segoe UI", 10, "bold"),
        )
        style.map(
            "NetTwin.Treeview",
            background=[("selected", "#dbeafe")],
            foreground=[("selected", "#1e3a8a")],
        )
        style.map("NetTwin.Treeview.Heading", background=[("active", "#e5e7eb")])

        tree = ttk.Treeview(
            wrap,
            columns=columns,
            show="headings",
            style="NetTwin.Treeview",
        )
        for col, head, w in zip(columns, headings, widths):
            tree.heading(col, text=head)
            tree.column(col, width=w, anchor="w")

        vsb = ttk.Scrollbar(wrap, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=vsb.set)
        tree.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")
        return tree

    # ------------------------------------------------------------------ scan
    def start_scan(self, full: bool) -> None:
        if self._scanning:
            return
        self._scanning = True
        self.btn_quick.configure(state="disabled")
        self.btn_full.configure(state="disabled")
        msg = (
            "完整扫描中（含局域网，大约几十秒）…"
            if full
            else "正在看本机开了哪些服务…"
        )
        self.status.configure(text=f"[{_ts()}] {msg}")

        def worker() -> None:
            try:
                data = run_full_scan(
                    lan=full,
                    docker=True,
                    shares=True,
                    printers=True,
                    http_probe=True,
                )
                self._scan_q.put(("ok", data))
            except Exception as e:
                self._scan_q.put(("err", str(e)))

        threading.Thread(target=worker, daemon=True).start()

    def _poll_queue(self) -> None:
        try:
            while True:
                kind, payload = self._scan_q.get_nowait()
                self._scanning = False
                self.btn_quick.configure(state="normal")
                self.btn_full.configure(state="normal")
                if kind == "ok":
                    self._data = payload
                    self._render(payload)
                    host = (payload.get("host") or {}).get("hostname") or ""
                    self.status.configure(
                        text=f"[{_ts()}] 看完了 · {host} · 耗时 {payload.get('elapsed_s')}s"
                    )
                else:
                    self.status.configure(text=f"[{_ts()}] 扫描失败: {payload}")
        except queue.Empty:
            pass
        self.after(200, self._poll_queue)

    # ------------------------------------------------------------------ render
    def _render(self, data: dict[str, Any]) -> None:
        plain = data.get("plain") or {}
        self._render_plain(plain)
        self._render_tables(data)

    def _clear_children(self, frame: ctk.CTkFrame) -> None:
        for w in frame.winfo_children():
            w.destroy()

    def _render_plain(self, plain: dict[str, Any]) -> None:
        ov = plain.get("overview") or {}
        if not ov:
            self.hero_title.configure(text="没有生成人话结论")
            return

        grade = ov.get("grade") or "ok"
        bg, accent, soft = LEVEL_COLOR.get(grade, LEVEL_COLOR["ok"])
        self.hero.configure(fg_color=bg)
        self.hero_grade.configure(
            text=ov.get("grade_label") or "",
            text_color=soft,
        )
        self.hero_title.configure(text=ov.get("headline") or "")
        self.hero_summary.configure(text=ov.get("summary") or "")
        self.hero_meta.configure(
            text=f"电脑名：{ov.get('hostname') or '—'}　　地址：{ov.get('ip_text') or '—'}"
        )
        c = ov.get("counts") or {}
        self.hero_counts.configure(
            text=(
                f"建议留意 {c.get('risk', 0)}　·　"
                f"值得知道 {c.get('watch', 0)}　·　"
                f"正常说明 {c.get('info', 0)}　·　"
                f"可忽略 {c.get('ok', 0)}"
            )
        )

        lines = ov.get("one_minute_read") or []
        if lines:
            numbered = "\n".join(f"{i}. {t}" for i, t in enumerate(lines, 1))
            self.minute_text.configure(text=numbered)
        else:
            self.minute_text.configure(text="（无）")

        # findings
        self._clear_children(self.findings_frame)
        findings = plain.get("findings") or []
        primary = [f for f in findings if f.get("level") != "ok"]
        secondary = [f for f in findings if f.get("level") == "ok"]

        for f in primary:
            self._add_finding_card(self.findings_frame, f)
        if secondary:
            box = ctk.CTkFrame(
                self.findings_frame,
                corner_radius=10,
                fg_color=LEVEL_COLOR["ok"][0],
                border_width=1,
                border_color="#bbf7d0",
            )
            box.pack(fill="x", pady=6)
            ctk.CTkLabel(
                box,
                text=f"可忽略 · {len(secondary)} 条（系统默认项，点开下方详细表也可看）",
                font=ctk.CTkFont(size=13, weight="bold"),
                text_color=LEVEL_COLOR["ok"][2],
            ).pack(anchor="w", padx=12, pady=(10, 4))
            for f in secondary:
                self._add_finding_card(box, f, compact=True)
            ctk.CTkLabel(box, text="").pack(pady=4)

        # exposed strip
        self._clear_children(self.exposed_frame)
        cards = plain.get("exposed_services") or []
        if not cards:
            ctk.CTkLabel(
                self.exposed_frame,
                text="没有特别列出的对外服务，或需要更高权限才能看全。",
                text_color="#6b7280",
            ).pack(anchor="w")
            return

        # grid-like rows of cards
        row: Optional[ctk.CTkFrame] = None
        for i, card in enumerate(cards):
            if i % 3 == 0:
                row = ctk.CTkFrame(self.exposed_frame, fg_color="transparent")
                row.pack(fill="x", pady=3)
            assert row is not None
            lv = card.get("level") or "info"
            bg, _a, soft = LEVEL_COLOR.get(lv, LEVEL_COLOR["info"])
            cell = ctk.CTkFrame(
                row,
                corner_radius=10,
                fg_color=bg,
                width=320,
                border_width=1,
                border_color="#e5e7eb",
            )
            cell.pack(side="left", fill="both", expand=True, padx=4)
            cell.pack_propagate(True)
            ctk.CTkLabel(
                cell,
                text=f"端口 {card.get('port')} · {card.get('level_label') or ''}",
                font=ctk.CTkFont(size=11),
                text_color=soft,
            ).pack(anchor="w", padx=10, pady=(8, 0))
            ctk.CTkLabel(
                cell,
                text=card.get("title") or "",
                font=ctk.CTkFont(size=13, weight="bold"),
                text_color="#111827",
                wraplength=280,
                justify="left",
            ).pack(anchor="w", padx=10, pady=(2, 0))
            ctk.CTkLabel(
                cell,
                text=card.get("who") or "",
                font=ctk.CTkFont(size=11),
                text_color="#6b7280",
                wraplength=280,
                justify="left",
            ).pack(anchor="w", padx=10, pady=(2, 0))
            ctk.CTkLabel(
                cell,
                text=card.get("one_liner") or "",
                font=ctk.CTkFont(size=11),
                text_color="#4b5563",
                wraplength=280,
                justify="left",
            ).pack(anchor="w", padx=10, pady=(2, 10))

    def _add_finding_card(
        self, parent: ctk.CTkFrame, f: dict[str, Any], compact: bool = False
    ) -> None:
        lv = f.get("level") or "info"
        bg, accent, soft = LEVEL_COLOR.get(lv, LEVEL_COLOR["info"])
        card = ctk.CTkFrame(
            parent,
            corner_radius=10,
            fg_color=bg,
            border_width=1,
            border_color=accent,
        )
        card.pack(fill="x", pady=5)

        inner = ctk.CTkFrame(card, fg_color="transparent")
        inner.pack(fill="x", padx=12, pady=10 if not compact else 6)

        head = ctk.CTkFrame(inner, fg_color="transparent")
        head.pack(fill="x")
        ctk.CTkLabel(
            head,
            text=f.get("level_label") or lv,
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color=soft,
            width=70,
            anchor="w",
        ).pack(side="left")
        ctk.CTkLabel(
            head,
            text=f.get("category") or "",
            font=ctk.CTkFont(size=11),
            text_color="#6b7280",
        ).pack(side="left", padx=8)
        ctk.CTkLabel(
            head,
            text=f.get("title") or "",
            font=ctk.CTkFont(size=13 if not compact else 12, weight="bold"),
            text_color="#111827",
            wraplength=900,
            justify="left",
            anchor="w",
        ).pack(side="left", fill="x", expand=True)

        ctk.CTkLabel(
            inner,
            text=f.get("meaning") or "",
            font=ctk.CTkFont(size=12),
            text_color="#374151",
            wraplength=980,
            justify="left",
            anchor="w",
        ).pack(fill="x", pady=(4, 2))
        ctk.CTkLabel(
            inner,
            text="要不要管：" + (f.get("action") or ""),
            font=ctk.CTkFont(size=12),
            text_color="#4b5563",
            wraplength=980,
            justify="left",
            anchor="w",
        ).pack(fill="x")
        if f.get("detail") and not compact:
            ctk.CTkLabel(
                inner,
                text=str(f.get("detail")),
                font=ctk.CTkFont(size=11, family="Consolas"),
                text_color="#6b7280",
                wraplength=980,
                justify="left",
                anchor="w",
            ).pack(fill="x", pady=(2, 0))

    def _fill_tree(self, tree: ttk.Treeview, rows: list[tuple]) -> None:
        tree.delete(*tree.get_children())
        for row in rows:
            tree.insert("", "end", values=row)

    def _render_tables(self, data: dict[str, Any]) -> None:
        local = data.get("local") or {}

        # ports
        port_rows = []
        for r in local.get("listeners") or []:
            if r.get("loopback_only"):
                who = "仅本机"
            elif r.get("exposed"):
                who = "局域网可能"
            else:
                who = "—"
            port_rows.append(
                (
                    r.get("port"),
                    r.get("proto"),
                    r.get("ip"),
                    r.get("service"),
                    r.get("process") or "—",
                    r.get("pid") if r.get("pid") is not None else "—",
                    who,
                )
            )
        self._fill_tree(self.tree_ports, port_rows)

        # processes
        proc_rows = []
        for r in local.get("processes_listening") or []:
            ports = ", ".join(
                f"{p.get('port')}/{p.get('proto')}" for p in (r.get("ports") or [])
            )
            path = (r.get("info") or {}).get("exe") or (r.get("info") or {}).get("cmdline") or "—"
            proc_rows.append((r.get("name"), r.get("pid") or "—", ports, path))
        self._fill_tree(self.tree_proc, proc_rows)

        # outbound
        out_rows = []
        for r in (local.get("outbound") or [])[:400]:
            out_rows.append(
                (
                    r.get("process") or "—",
                    r.get("pid") if r.get("pid") is not None else "—",
                    f"{r.get('local_ip')}:{r.get('local_port')}",
                    f"{r.get('remote_ip')}:{r.get('remote_port')}",
                    r.get("remote_service") or "",
                )
            )
        self._fill_tree(self.tree_out, out_rows)

        # lan
        lan = data.get("lan") or {}
        lan_rows = []
        if lan.get("skipped"):
            lan_rows.append(("", "（本次未扫局域网）", "请点「完整扫描」"))
        else:
            for h in lan.get("hosts") or []:
                svcs = ", ".join(
                    f"{p.get('port')} {p.get('service')}" for p in (h.get("ports") or [])
                )
                lan_rows.append((h.get("ip"), h.get("hostname") or "—", svcs))
            if not lan_rows:
                lan_rows.append(("", "未发现常见开放端口", str(lan.get("subnet_hints") or "")))
        self._fill_tree(self.tree_lan, lan_rows)

        # extra
        extra_rows: list[tuple] = []
        shares = (data.get("shares") or {}).get("shares") or []
        for s in shares:
            kind = "系统管理共享" if (s.get("admin") or str(s.get("name", "")).endswith("$")) else "用户共享"
            extra_rows.append(("共享", s.get("name"), s.get("path") or "", f"{kind} · {s.get('remark') or ''}"))
        if not shares:
            extra_rows.append(("共享", "—", "", (data.get("shares") or {}).get("raw_error") or "无"))

        for p in (data.get("printers") or {}).get("printers") or []:
            extra_rows.append(
                (
                    "打印机",
                    p.get("name"),
                    p.get("port") or "",
                    f"{'已共享' if p.get('shared') else '未共享'} · {p.get('driver') or ''}",
                )
            )

        docker = data.get("docker") or {}
        if docker.get("available"):
            for c in docker.get("containers") or []:
                ports = ", ".join(
                    f"{x.get('host_port')}→{x.get('container_port')}"
                    for x in (c.get("ports") or [])
                    if x.get("host_port")
                )
                extra_rows.append(
                    ("Docker", c.get("name"), c.get("image") or "", f"{c.get('state') or c.get('status') or ''} {ports}")
                )
        else:
            extra_rows.append(("Docker", "未检测到", "", docker.get("error") or ""))

        for b in data.get("http_banners") or []:
            extra_rows.append(
                (
                    "HTTP",
                    b.get("url"),
                    str(b.get("status") or b.get("error") or ""),
                    f"{b.get('server') or ''} {b.get('title') or ''}".strip(),
                )
            )
        self._fill_tree(self.tree_extra, extra_rows)


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="net-twin GUI")
    parser.add_argument(
        "--full",
        action="store_true",
        help="start with full LAN scan instead of quick local",
    )
    args = parser.parse_args(argv)

    app = NetTwinApp(start_full=bool(args.full))
    app.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
