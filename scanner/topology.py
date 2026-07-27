from __future__ import annotations

from typing import Any


def build_topology(scan: dict[str, Any]) -> dict[str, Any]:
    """
    Convert scan result into nodes + edges for the graph UI.

    Node types:
      self, interface, process, listen, docker, share, printer, lan_host, remote
    """
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    seen_nodes: set[str] = set()

    def add_node(nid: str, label: str, ntype: str, **meta: Any) -> None:
        if nid in seen_nodes:
            return
        seen_nodes.add(nid)
        nodes.append({"id": nid, "label": label, "type": ntype, "meta": meta})

    def add_edge(src: str, dst: str, label: str = "", etype: str = "link") -> None:
        edges.append({"from": src, "to": dst, "label": label, "type": etype})

    host = scan.get("host") or {}
    hostname = host.get("hostname") or "this-pc"
    local_ips = host.get("ips") or []

    self_id = "self"
    add_node(self_id, hostname, "self", ips=local_ips)

    for ip in local_ips:
        iid = f"if:{ip}"
        add_node(iid, ip, "interface")
        add_edge(self_id, iid, "nic", "owns")

    local = scan.get("local") or {}
    # Processes with listening ports
    for proc in local.get("processes_listening") or []:
        pid = proc.get("pid") or 0
        name = proc.get("name") or "unknown"
        nid = f"proc:{pid}:{name}"
        add_node(nid, f"{name}\npid {pid}", "process", pid=pid, name=name)
        add_edge(self_id, nid, "runs", "owns")
        for p in proc.get("ports") or []:
            lid = f"listen:{p.get('proto')}:{p.get('ip')}:{p.get('port')}"
            exposed = p.get("exposed")
            label = f"{p.get('port')}/{p.get('proto')}\n{p.get('service')}"
            add_node(
                lid,
                label,
                "listen",
                port=p.get("port"),
                proto=p.get("proto"),
                exposed=exposed,
                service=p.get("service"),
            )
            add_edge(nid, lid, "bind", "bind")
            # attach listen to one representative interface (avoid edge explosion)
            lip = p.get("ip")
            if lip and lip not in ("0.0.0.0", "::", ""):
                iid = f"if:{lip}"
                if iid in seen_nodes:
                    add_edge(lid, iid, "on", "bind")
            elif lip in ("0.0.0.0", "::"):
                # prefer a non-APIPA NIC as the "exposed on" anchor
                preferred = next(
                    (ip for ip in local_ips if not ip.startswith("169.254.")),
                    local_ips[0] if local_ips else None,
                )
                if preferred:
                    iid = f"if:{preferred}"
                    if iid in seen_nodes:
                        add_edge(lid, iid, "all-if", "bind")

    # Docker
    docker = scan.get("docker") or {}
    if docker.get("available"):
        dock_id = "docker"
        add_node(dock_id, "Docker", "docker", engine=docker.get("engine"))
        add_edge(self_id, dock_id, "engine", "owns")
        for c in docker.get("containers") or []:
            if (c.get("state") or "").lower() not in ("running",) and "Up" not in (
                c.get("status") or ""
            ):
                # still show all, but mark
                pass
            cid = f"ctr:{(c.get('name') or c.get('id') or 'x')}"
            add_node(
                cid,
                c.get("name") or c.get("id") or "container",
                "docker",
                image=c.get("image"),
                state=c.get("state") or c.get("status"),
            )
            add_edge(dock_id, cid, "container", "owns")
            for p in c.get("ports") or []:
                if p.get("host_port"):
                    lid = f"listen:TCP:{p.get('host_ip') or '0.0.0.0'}:{p.get('host_port')}"
                    if lid not in seen_nodes:
                        add_node(
                            lid,
                            f"{p.get('host_port')}/TCP\n{c.get('name')}",
                            "listen",
                            port=p.get("host_port"),
                            exposed=True,
                            service=f"docker:{c.get('name')}",
                        )
                    add_edge(cid, lid, f"→{p.get('container_port')}", "publish")

    # Shares
    shares = scan.get("shares") or {}
    for s in shares.get("shares") or []:
        sid = f"share:{s.get('name')}"
        add_node(
            sid,
            f"\\\\{hostname}\\{s.get('name')}",
            "share",
            path=s.get("path"),
            admin=s.get("admin"),
        )
        add_edge(self_id, sid, "smb", "export")

    # Printers
    printers = scan.get("printers") or {}
    for p in printers.get("printers") or []:
        pid = f"printer:{p.get('name')}"
        add_node(
            pid,
            p.get("name") or "printer",
            "printer",
            shared=p.get("shared"),
            port=p.get("port"),
        )
        add_edge(self_id, pid, "print", "export")

    # LAN hosts
    lan = scan.get("lan") or {}
    for h in lan.get("hosts") or []:
        hid = f"lan:{h.get('ip')}"
        label = h.get("hostname") or h.get("ip")
        if h.get("hostname"):
            label = f"{h.get('hostname')}\n{h.get('ip')}"
        add_node(
            hid,
            label,
            "lan_host",
            ip=h.get("ip"),
            services=h.get("services"),
            ports=h.get("ports"),
        )
        # edge from matching subnet interface
        linked = False
        hip = h.get("ip") or ""
        for ip in local_ips:
            if ip.rsplit(".", 1)[0] == hip.rsplit(".", 1)[0]:
                add_edge(f"if:{ip}", hid, "lan", "lan")
                linked = True
                break
        if not linked:
            add_edge(self_id, hid, "lan", "lan")

    # Top outbound remotes (limit clutter)
    for r in (local.get("remote_summary") or [])[:25]:
        rid = f"remote:{r.get('ip')}"
        add_node(
            rid,
            r.get("ip"),
            "remote",
            connections=r.get("connections"),
            ports=r.get("ports"),
            processes=r.get("processes"),
        )
        add_edge(self_id, rid, f"{r.get('connections')} conn", "outbound")

    return {
        "nodes": nodes,
        "edges": edges,
        "stats": {
            "node_count": len(nodes),
            "edge_count": len(edges),
        },
    }
