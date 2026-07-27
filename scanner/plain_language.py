from __future__ import annotations

from collections import defaultdict
from typing import Any, Optional

# level: risk > watch > info > ok
LEVEL_ORDER = {"risk": 0, "watch": 1, "info": 2, "ok": 3}
LEVEL_LABEL = {
    "risk": "建议留意",
    "watch": "值得知道",
    "info": "正常说明",
    "ok": "可忽略",
}

# port → (中文名, 一句话解释, 默认等级 when exposed)
PORT_TALK: dict[int, tuple[str, str, str]] = {
    21: ("文件传输 FTP", "老式传文件服务，密码可能明文，一般家里不需要对外开。", "risk"),
    22: ("远程终端 SSH", "可以远程登录这台电脑的命令行，密码弱时很危险。", "risk"),
    23: ("Telnet", "几乎无加密的远程登录，不建议开启。", "risk"),
    80: ("网站服务 HTTP", "本机在跑网页服务（未加密）。", "watch"),
    135: ("Windows 远程调用", "系统组件，局域网管理会用到；别暴露到公网。", "ok"),
    139: ("网上邻居(旧)", "老版文件共享相关，系统常见。", "ok"),
    443: ("网站服务 HTTPS", "本机在跑加密网页服务。", "watch"),
    445: ("文件共享 SMB", "Windows 共享文件夹用的通道；管理共享也走这里。", "watch"),
    554: ("摄像头视频流 RTSP", "常见监控/摄像头视频协议。", "info"),
    3389: ("远程桌面 RDP", "别人可以用远程桌面连进你的图形界面，务必强密码。", "risk"),
    5900: ("远程桌面 VNC", "类似远程桌面的另一种方式。", "risk"),
    3306: ("MySQL 数据库", "数据库端口，一般只应本机访问，不应对外。", "risk"),
    5432: ("PostgreSQL 数据库", "数据库端口，一般只应本机访问。", "risk"),
    6379: ("Redis 缓存", "经常被扫；若无密码且对外，风险很高。", "risk"),
    27017: ("MongoDB 数据库", "数据库端口，一般只应本机访问。", "risk"),
    1433: ("SQL Server 数据库", "数据库端口，一般只应本机访问。", "risk"),
    2375: ("Docker 远程接口(无加密)", "几乎等于把容器控制权交出，极危险。", "risk"),
    2376: ("Docker 远程接口(TLS)", "Docker 远程管理，确认只有你自己能连。", "watch"),
    7890: ("代理 HTTP(常见 Clash)", "本机代理软件的入口，一般只给自己用。", "info"),
    7891: ("代理 SOCKS(常见 Clash)", "本机代理软件的入口。", "info"),
    8080: ("网页/代理备用端口", "常见开发服务器或代理端口。", "watch"),
    8000: ("网页开发服务", "常见本地网站/开发服务。", "info"),
    8888: ("网页备用端口", "常见本地工具面板。", "info"),
    5000: ("网页/开发服务", "常见本地服务端口。", "info"),
    5357: ("Windows 网络发现", "系统网络发现相关，通常可忽略。", "ok"),
    5353: ("设备发现 mDNS", "自动发现打印机/音箱等，常见。", "ok"),
    1900: ("设备发现 UPnP", "路由器/智能设备发现用。", "ok"),
    53: ("域名解析 DNS", "若本机在当 DNS，或系统相关。", "info"),
    1883: ("物联网 MQTT", "设备消息通道。", "info"),
    9100: ("网络打印机直打", "打印相关。", "info"),
    631: ("打印服务 IPP", "网络打印。", "info"),
    32400: ("Plex 影音", "家庭影音服务器。", "info"),
    25565: ("Minecraft 游戏", "我的世界服务器端口。", "info"),
}

# process name keywords (lower) → (显示名, 说明)
PROC_TALK: list[tuple[str, str, str]] = [
    ("clash", "代理软件 Clash/FlClash", "科学上网/代理客户端，端口给浏览器走代理用。"),
    ("flclash", "代理软件 FlClash", "科学上网/代理客户端。"),
    ("v2ray", "代理软件 V2Ray", "代理客户端。"),
    ("xray", "代理软件 Xray", "代理客户端。"),
    ("sing-box", "代理软件 sing-box", "代理客户端。"),
    ("chrome", "浏览器 Chrome", "网页浏览，出网很正常。"),
    ("msedge", "浏览器 Edge", "网页浏览，出网很正常。"),
    ("firefox", "浏览器 Firefox", "网页浏览，出网很正常。"),
    ("qq", "QQ", "聊天软件联网。"),
    ("wechat", "微信", "聊天软件联网。"),
    ("weixin", "微信", "聊天软件联网。"),
    ("dingtalk", "钉钉", "办公软件联网。"),
    ("steam", "Steam", "游戏平台联网。"),
    ("docker", "Docker", "容器引擎。"),
    ("code", "VS Code / 编辑器", "编辑器联网（扩展/更新）。"),
    ("cursor", "Cursor 编辑器", "编辑器联网。"),
    ("adb", "Android 调试 ADB", "手机/模拟器调试桥。"),
    ("python", "Python 程序", "脚本或本地服务。"),
    ("node", "Node.js 程序", "前端/本地服务常见。"),
    ("svchost", "Windows 系统服务", "系统自带，一般可忽略。"),
    ("system", "Windows 系统内核", "系统自带。"),
    ("lsass", "Windows 安全子系统", "系统登录安全相关。"),
    ("spoolsv", "打印服务", "打印机相关。"),
    ("searchindexer", "Windows 搜索索引", "系统搜索。"),
    ("msmpeng", "Windows 安全中心", "杀毒/防护。"),
    ("wps", "WPS 办公", "办公软件。"),
    ("thunder", "下载工具", "下载类软件。"),
    ("idman", "下载工具 IDM", "下载类软件。"),
]


def _level_max(a: str, b: str) -> str:
    return a if LEVEL_ORDER.get(a, 9) <= LEVEL_ORDER.get(b, 9) else b


def _proc_talk(name: Optional[str]) -> tuple[str, str]:
    if not name:
        return "未知程序", "没识别出进程名（可能需要管理员权限才能看全）。"
    low = name.lower()
    for key, title, desc in PROC_TALK:
        if key in low:
            return title, desc
    return name, f"程序 {name} 占用了网络端口或连接。"


def _port_talk(port: int, service: Optional[str] = None) -> tuple[str, str, str]:
    if port in PORT_TALK:
        return PORT_TALK[port]
    if service and service not in (f"port-{port}",):
        return service, f"端口 {port}，识别为 {service}。", "info"
    return f"端口 {port}", f"本机有程序在 {port} 端口等人连接。", "info"


def _finding(
    *,
    level: str,
    title: str,
    meaning: str,
    action: str,
    category: str,
    detail: Optional[str] = None,
    tags: Optional[list[str]] = None,
) -> dict[str, Any]:
    return {
        "level": level,
        "level_label": LEVEL_LABEL.get(level, level),
        "title": title,
        "meaning": meaning,
        "action": action,
        "category": category,
        "detail": detail,
        "tags": tags or [],
    }


def build_plain_language(scan: dict[str, Any]) -> dict[str, Any]:
    """Turn raw scan into 人话 summary + findings."""
    findings: list[dict[str, Any]] = []
    host = scan.get("host") or {}
    local = scan.get("local") or {}
    listeners = local.get("listeners") or []
    outbound = local.get("outbound") or []
    remotes = local.get("remote_summary") or []
    shares = (scan.get("shares") or {}).get("shares") or []
    printers = (scan.get("printers") or {}).get("printers") or []
    docker = scan.get("docker") or {}
    lan = scan.get("lan") or {}
    banners = scan.get("http_banners") or []

    hostname = host.get("hostname") or "这台电脑"
    ips = [ip for ip in (host.get("ips") or []) if not ip.startswith("169.254.")]
    if not ips:
        ips = host.get("ips") or []

    # --- aggregate listeners ---
    exposed_tcp: dict[int, dict[str, Any]] = {}
    loopback_interesting: list[dict[str, Any]] = []
    system_noise_ports = {135, 139, 445, 5357, 5353, 1900, 137, 138}
    # Windows RPC / dynamic high ports — collapse into one 人话 item
    win_dynamic: list[dict[str, Any]] = []
    SYSTEM_PROCS = {
        "svchost.exe",
        "system",
        "lsass.exe",
        "wininit.exe",
        "services.exe",
        "spoolsv.exe",
        "jhi_service.exe",
        "memory compression",
    }

    for L in listeners:
        port = L.get("port")
        if port is None:
            continue
        port = int(port)
        proto = (L.get("proto") or "TCP").upper()
        # skip most high ephemeral UDP listeners for summary
        if proto == "UDP" and port > 1024 and port not in PORT_TALK:
            continue

        name, desc, base_level = _port_talk(port, L.get("service"))
        proc = L.get("process")
        proc_l = (proc or "").lower()
        pt, _pd = _proc_talk(proc)
        exposed = bool(L.get("exposed"))
        loopback = bool(L.get("loopback_only"))

        if exposed and proto == "TCP":
            is_win_dyn = (
                port >= 49152
                and port not in PORT_TALK
                and (not proc or proc_l in SYSTEM_PROCS or "svchost" in proc_l)
            )
            if is_win_dyn:
                win_dynamic.append({"port": port, "process": proc or "?", "ip": L.get("ip")})
                continue
            # app high ports still show, but as info unless known
            if port >= 49152 and port not in PORT_TALK:
                base_level = "info"
                name = f"软件自建服务（{proc or '未知程序'}）"
                desc = (
                    f"端口 {port} 是高位动态端口，多半是某个软件自己开的通道，"
                    "不一定是危险服务。"
                )

            cur = exposed_tcp.get(port)
            entry = {
                "port": port,
                "name": name,
                "desc": desc,
                "level": base_level,
                "processes": {pt},
                "proc_raw": {proc} if proc else set(),
                "ips": {L.get("ip")},
            }
            if cur:
                cur["processes"] |= entry["processes"]
                cur["proc_raw"] |= entry["proc_raw"]
                cur["ips"] |= entry["ips"]
                cur["level"] = _level_max(cur["level"], base_level)
            else:
                exposed_tcp[port] = entry
        elif loopback and port in PORT_TALK and PORT_TALK[port][2] in (
            "risk",
            "watch",
            "info",
        ):
            if port in (7890, 7891, 3306, 6379, 27017, 8080, 8000, 5000, 8888):
                loopback_interesting.append(
                    {
                        "port": port,
                        "name": name,
                        "desc": desc,
                        "process": pt,
                        "level": "info",
                    }
                )

    # findings from exposed ports (named / interesting only)
    for port, e in sorted(
        exposed_tcp.items(), key=lambda x: (LEVEL_ORDER.get(x[1]["level"], 9), x[0])
    ):
        procs = "、".join(sorted(e["processes"])) or "未知程序"
        level = e["level"]
        if port == 445:
            level = "watch"
            action = (
                "若你在公共 Wi‑Fi，可在「高级共享设置」里关掉文件共享；"
                "家里有 NAS/共享需求可保留。管理共享(C$)不等于你主动共享了相册。"
            )
        elif level == "risk":
            action = (
                f"确认是否自己需要「{e['name']}」。不需要就关掉对应软件/服务；"
                "需要的话务必强密码，并避免在公共网络打开。"
            )
        elif level == "watch":
            action = "确认是你自己开的服务。若只是自己用，可改成仅本机访问（绑定 127.0.0.1）。"
        elif level == "info":
            action = "多半是你装的工具，自己知道就行。"
        else:
            action = "系统常见项，一般不用管。"

        if port in system_noise_ports and level == "ok":
            title = f"系统网络组件：{e['name']}（端口 {port}）"
        else:
            prefix = "局域网可能访问到" if level in ("risk", "watch", "info") else ""
            title = f"{prefix}{e['name']}（端口 {port}）"

        findings.append(
            _finding(
                level=level,
                title=title,
                meaning=f"{e['desc']} 当前由【{procs}】提供。",
                action=action,
                category="端口服务",
                detail=f"绑定地址: {', '.join(str(x) for x in e['ips'] if x)} · 进程: {procs}",
                tags=[f"端口{port}", procs],
            )
        )

    if win_dynamic:
        ports_s = ", ".join(str(x["port"]) for x in win_dynamic[:12])
        if len(win_dynamic) > 12:
            ports_s += f" 等共 {len(win_dynamic)} 个"
        findings.append(
            _finding(
                level="ok",
                title=f"Windows 系统后台动态端口（{len(win_dynamic)} 个）",
                meaning=(
                    "这些是系统自动开的高位端口（常见 RPC/服务通道），"
                    "几乎每台 Windows 都有，看起来吓人但通常可忽略。"
                ),
                action="一般不用管。除非你在做专业加固，否则不必一个个关。",
                category="端口服务",
                detail=f"端口: {ports_s}",
                tags=["系统", "动态端口"],
            )
        )

    # loopback proxy etc — consolidate
    seen_lb = set()
    for item in loopback_interesting:
        if item["port"] in seen_lb:
            continue
        seen_lb.add(item["port"])
        findings.append(
            _finding(
                level="info",
                title=f"仅本机可用：{item['name']}（端口 {item['port']}）",
                meaning=f"{item['desc']} 只监听本机，局域网别人通常连不上。相关程序：{item['process']}。",
                action="正常自用配置，一般不用改。",
                category="本机服务",
                tags=[f"端口{item['port']}", "仅本机"],
            )
        )

    # --- shares ---
    admin_shares = [s for s in shares if s.get("admin") or str(s.get("name", "")).endswith("$")]
    user_shares = [s for s in shares if s not in admin_shares and s.get("name")]
    if admin_shares:
        names = "、".join(s.get("name") or "?" for s in admin_shares)
        findings.append(
            _finding(
                level="ok",
                title="系统自带的管理共享（不是你主动共享文件夹）",
                meaning=(
                    f"检测到 {names}。这是 Windows 默认给管理员远程维护用的，"
                    "不等于你把 C 盘相册共享给同事了。别人要访问通常还需要你的管理员账号密码。"
                ),
                action="一般可忽略。若特别在意，可搜索关闭「默认管理共享」，但部分远程管理会受影响。",
                category="文件共享",
                detail=names,
                tags=["SMB", "管理共享"],
            )
        )
    if user_shares:
        names = "、".join(s.get("name") or "?" for s in user_shares)
        findings.append(
            _finding(
                level="watch",
                title=f"你（或软件）主动共享了文件夹：{names}",
                meaning="局域网里知道路径的人，在权限允许时可能访问这些共享。",
                action="到「文件资源管理器 → 右键文件夹 → 属性 → 共享」检查是否还需要；不需要就停止共享。",
                category="文件共享",
                tags=["SMB", "用户共享"],
            )
        )
    if not shares:
        findings.append(
            _finding(
                level="ok",
                title="没有枚举到共享（或无权限查看）",
                meaning="当前没有列出 SMB 共享项。",
                action="可忽略。",
                category="文件共享",
            )
        )

    # --- printers ---
    shared_printers = [p for p in printers if p.get("shared")]
    if printers:
        findings.append(
            _finding(
                level="ok" if not shared_printers else "info",
                title=f"本机有 {len(printers)} 个打印机/虚拟打印机",
                meaning=(
                    "包括 WPS PDF、Microsoft Print to PDF 这类“假打印机”，很常见。"
                    + (
                        f" 其中已共享到网络：{', '.join(p.get('name') or '' for p in shared_printers)}。"
                        if shared_printers
                        else " 目前没有看到对网络共享的打印机。"
                    )
                ),
                action="虚拟打印机不用管；若共享了实体打印机，确认家人/同事需要即可。",
                category="打印机",
                tags=[p.get("name") or "" for p in printers[:6]],
            )
        )

    # --- docker ---
    if docker.get("available"):
        ctrs = docker.get("containers") or []
        pub = [p for p in (docker.get("published_ports") or []) if p.get("host_port")]
        running = [
            c
            for c in ctrs
            if "up" in (c.get("status") or "").lower()
            or (c.get("state") or "").lower() == "running"
        ]
        if pub:
            ports = ", ".join(
                f"{p.get('host_port')}→容器{p.get('container_port')}({p.get('container')})"
                for p in pub[:12]
            )
            findings.append(
                _finding(
                    level="watch",
                    title=f"Docker 把 {len(pub)} 个端口映射到了本机",
                    meaning=f"容器服务可以通过这些本机端口访问。映射：{ports}",
                    action="确认数据库类端口不要映射成 0.0.0.0 对外；只自己用可绑 127.0.0.1。",
                    category="Docker",
                    tags=["Docker"],
                )
            )
        else:
            findings.append(
                _finding(
                    level="info",
                    title=f"检测到 Docker（容器约 {len(ctrs)} 个，运行中约 {len(running)}）",
                    meaning="当前没有看到映射到主机的端口，或容器未发布端口。",
                    action="可忽略。",
                    category="Docker",
                )
            )
    else:
        findings.append(
            _finding(
                level="ok",
                title="未检测到 Docker",
                meaning=docker.get("error") or "本机没有可用的 Docker 命令行。",
                action="不用 Docker 就可忽略。",
                category="Docker",
            )
        )

    # --- outbound ---
    by_proc: dict[str, int] = defaultdict(int)
    for o in outbound:
        by_proc[_proc_talk(o.get("process"))[0]] += 1
    top_procs = sorted(by_proc.items(), key=lambda x: -x[1])[:8]
    if outbound:
        proc_txt = "、".join(f"{n}({c}条)" for n, c in top_procs) or "未知"
        findings.append(
            _finding(
                level="info",
                title=f"当前有 {len(outbound)} 条正在访问外网的连接",
                meaning=f"主要是这些程序在联网：{proc_txt}。连到约 {len(remotes)} 个外部地址。",
                action="浏览器、代理、聊天软件出网都正常。若出现完全不认识的程序大量出网，再排查。",
                category="出网",
                detail=proc_txt,
                tags=["出网"],
            )
        )
    else:
        findings.append(
            _finding(
                level="ok",
                title="当前几乎没有已建立的出网连接",
                meaning="可能刚空闲，或需要管理员权限才能看全。",
                action="可忽略。",
                category="出网",
            )
        )

    # --- http banners ---
    ok_banners = [b for b in banners if b.get("status") and not b.get("error")]
    if ok_banners:
        titles = []
        for b in ok_banners[:8]:
            t = b.get("title") or b.get("server") or "网页服务"
            titles.append(f"{b.get('url')} → {t}")
        findings.append(
            _finding(
                level="info",
                title=f"本机探到 {len(ok_banners)} 个网页小服务",
                meaning="这些端口上确实能打开网页：" + "；".join(titles),
                action="是你自己的面板/工具就保留；不认识就对照上面的端口项处理。",
                category="网页服务",
                tags=["HTTP"],
            )
        )

    # --- LAN ---
    if lan.get("skipped"):
        findings.append(
            _finding(
                level="info",
                title="这次没扫局域网邻居",
                meaning="快速模式只看本机。想看同一 Wi‑Fi/网线里还有哪些设备的服务，请点「完整扫描」。",
                action="需要时点完整扫描（大约几十秒）。",
                category="局域网",
            )
        )
    else:
        hosts = lan.get("hosts") or []
        if hosts:
            lines = []
            for h in hosts[:15]:
                svcs = "、".join(h.get("services") or []) or "有开放端口"
                nm = h.get("hostname") or ""
                lines.append(f"{h.get('ip')}{(' ('+nm+')') if nm else ''}：{svcs}")
            findings.append(
                _finding(
                    level="info",
                    title=f"局域网里发现 {len(hosts)} 台有开放服务的设备",
                    meaning="同一网段可能访问到的服务：\n" + "\n".join(lines),
                    action="用于找 NAS、打印机、摄像头、同事电脑上的网页。陌生设备且端口敏感时再留意。",
                    category="局域网",
                    tags=["局域网"],
                )
            )
        else:
            findings.append(
                _finding(
                    level="ok",
                    title="局域网扫描没发现常见开放端口",
                    meaning=(
                        f"已扫 {(lan.get('subnet_hints') or ['网段'])}，"
                        "可能设备开了防火墙，或没有跑我们探测的那几个端口。"
                    ),
                    action="可忽略；不代表网里没设备，只是没扫到这些服务。",
                    category="局域网",
                )
            )

    # sort findings
    findings.sort(key=lambda f: (LEVEL_ORDER.get(f["level"], 9), f.get("category") or ""))

    counts = {k: 0 for k in LEVEL_ORDER}
    for f in findings:
        counts[f["level"]] = counts.get(f["level"], 0) + 1

    # headline
    risk_n = counts.get("risk", 0)
    watch_n = counts.get("watch", 0)
    if risk_n:
        grade = "risk"
        headline = f"发现 {risk_n} 项更值得留意的服务（如远程桌面/数据库等）"
        summary = (
            f"「{hostname}」当前有一些可能被局域网访问的重要端口。"
            "先看下面红色「建议留意」，确认是不是你自己开的。"
        )
    elif watch_n:
        grade = "watch"
        headline = f"整体还行，有 {watch_n} 项值得知道一下"
        summary = (
            f"「{hostname}」没有特别高危的典型端口画像，"
            "但有一些对外服务或共享相关项，扫一眼即可。"
        )
    else:
        grade = "ok"
        headline = "目前看起来比较普通，没有明显高危项"
        summary = (
            f"「{hostname}」主要是系统默认项和自用工具。"
            "下面绿色/蓝色说明可以当科普看。"
        )

    # cards for top exposed in plain words
    exposed_cards = []
    for port, e in sorted(
        exposed_tcp.items(), key=lambda x: (LEVEL_ORDER.get(x[1]["level"], 9), x[0])
    )[:20]:
        exposed_cards.append(
            {
                "port": port,
                "title": e["name"],
                "level": e["level"],
                "level_label": LEVEL_LABEL[e["level"]],
                "who": "、".join(sorted(e["processes"])),
                "one_liner": e["desc"],
            }
        )

    ip_txt = "、".join(ips) if ips else "未知"
    overview = {
        "hostname": hostname,
        "ips": ips,
        "ip_text": ip_txt,
        "headline": headline,
        "summary": summary,
        "grade": grade,
        "grade_label": LEVEL_LABEL.get(grade, grade),
        "counts": {
            "risk": counts.get("risk", 0),
            "watch": counts.get("watch", 0),
            "info": counts.get("info", 0),
            "ok": counts.get("ok", 0),
            "findings": len(findings),
        },
        "one_minute_read": _one_minute(
            hostname, ip_txt, risk_n, watch_n, exposed_tcp, admin_shares, user_shares, lan
        ),
    }

    return {
        "overview": overview,
        "findings": findings,
        "exposed_services": exposed_cards,
        "legend": [
            {"level": "risk", "label": "建议留意", "hint": "远程桌面、数据库等，确认是否自己需要"},
            {"level": "watch", "label": "值得知道", "hint": "对外网页/共享等，知道即可或收紧权限"},
            {"level": "info", "label": "正常说明", "hint": "代理、浏览器出网等常见情况"},
            {"level": "ok", "label": "可忽略", "hint": "系统默认项，一般不用管"},
        ],
    }


def _one_minute(
    hostname: str,
    ip_txt: str,
    risk_n: int,
    watch_n: int,
    exposed_tcp: dict,
    admin_shares: list,
    user_shares: list,
    lan: dict,
) -> list[str]:
    lines = [
        f"这台电脑叫「{hostname}」，地址大概是 {ip_txt}。",
    ]
    if exposed_tcp:
        # prefer named risk/watch first, then a couple info
        ranked = sorted(
            exposed_tcp.values(),
            key=lambda e: (LEVEL_ORDER.get(e["level"], 9), e["port"]),
        )
        prefer = [e for e in ranked if e["level"] in ("risk", "watch")]
        rest = [e for e in ranked if e["level"] not in ("risk", "watch")]
        top = (prefer + rest)[:5]
        bits = [f"{t['name']}({t['port']})" for t in top]
        lines.append("局域网里比较显眼的服务：" + "、".join(bits) + "。")
    else:
        lines.append("没有发现明显对外的 TCP 服务画像（或需要更高权限才能看全）。")

    if user_shares:
        lines.append(
            "你有自己建的文件夹共享："
            + "、".join(s.get("name") or "?" for s in user_shares)
            + "。"
        )
    elif admin_shares:
        lines.append(
            "只有系统自带的 C$/ADMIN$ 管理共享，不是你主动共享照片那种。"
        )

    if lan.get("skipped"):
        lines.append("局域网邻居还没扫；要点「完整扫描」才看得到。")
    else:
        n = lan.get("alive_hosts") or len(lan.get("hosts") or [])
        lines.append(f"局域网扫描发现约 {n} 台设备有开放端口。")

    if risk_n:
        lines.append(f"有 {risk_n} 条标成「建议留意」，优先看那些。")
    elif watch_n:
        lines.append(f"有 {watch_n} 条「值得知道」，其余大多可忽略。")
    else:
        lines.append("没有特别扎眼的高危项，可以当一次健康体检记录。")
    return lines
