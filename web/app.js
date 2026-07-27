/* net-twin frontend — 人话优先 */

const $ = (sel) => document.querySelector(sel);
const statusBar = $("#statusBar");
const statusText = $("#statusText");
const statusMeta = $("#statusMeta");
const kpi = $("#kpi");
const nodeDetail = $("#nodeDetail");

let network = null;
let lastData = null;
let graphInited = false;

const TYPE_COLOR = {
  self: "#5b8cff",
  interface: "#60a5fa",
  process: "#a78bfa",
  listen: "#3ecf8e",
  docker: "#38bdf8",
  share: "#f0b429",
  printer: "#fb7185",
  lan_host: "#34d399",
  remote: "#64748b",
};

function setStatus(kind, text, meta = "") {
  statusBar.className = "status-bar " + (kind || "");
  statusText.textContent = text;
  statusMeta.textContent = meta;
}

function esc(s) {
  return String(s ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function fmtTime(iso) {
  if (!iso) return "—";
  try {
    return new Date(iso).toLocaleString();
  } catch {
    return iso;
  }
}

async function scan(full = true) {
  const btnFull = $("#btnFull");
  const btnQuick = $("#btnQuick");
  btnFull.disabled = true;
  btnQuick.disabled = true;
  setStatus(
    "scanning",
    full ? "完整扫描中（含局域网，大约几十秒）…" : "正在看本机开了哪些服务…",
    ""
  );

  try {
    const url = full ? "/api/scan?full=true" : "/api/scan?full=false";
    const res = await fetch(url);
    const data = await res.json();
    if (!res.ok || data.error) {
      throw new Error(data.error || res.statusText);
    }
    lastData = data;
    graphInited = false;
    renderAll(data);
    setStatus(
      "ok",
      `看完了 · ${data.host?.hostname || ""}`,
      `耗时 ${data.elapsed_s}s · ${fmtTime(data.generated_at)}`
    );
  } catch (e) {
    setStatus("err", "扫描失败: " + e.message, "");
  } finally {
    btnFull.disabled = false;
    btnQuick.disabled = false;
  }
}

function renderAll(data) {
  renderPlain(data.plain || {});
  renderKpi(data);
  renderListen(data);
  renderProc(data);
  renderOut(data);
  renderLan(data);
  renderExtra(data);
  // 拓扑图等展开详情时再画，避免一上来卡
  const details = $("#detailsBlock");
  if (details && details.open) {
    renderGraph(data.topology || { nodes: [], edges: [] });
    graphInited = true;
  }
}

function renderPlain(plain) {
  const ov = plain.overview || null;
  const hero = $("#plainHero");
  const minute = $("#plainMinute");
  const legend = $("#plainLegend");
  const findingsEl = $("#findings");
  const strip = $("#exposedStrip");

  if (!ov) {
    hero.className = "plain-hero";
    hero.innerHTML = `<div class="empty-hint">还没有结果。点右上角开始扫描。</div>`;
    minute.hidden = true;
    legend.hidden = true;
    findingsEl.innerHTML = "";
    strip.hidden = true;
    return;
  }

  const c = ov.counts || {};
  hero.className = "plain-hero grade-" + (ov.grade || "ok");
  hero.innerHTML = `
    <div class="grade-pill">${esc(ov.grade_label || "")}</div>
    <h2>${esc(ov.headline || "")}</h2>
    <p class="summary">${esc(ov.summary || "")}</p>
    <div class="meta-line">电脑名：<b>${esc(ov.hostname)}</b>　·　地址：${esc(
      ov.ip_text || "—"
    )}</div>
    <div class="count-row">
      <div class="count-chip risk">建议留意 <b>${esc(c.risk ?? 0)}</b></div>
      <div class="count-chip watch">值得知道 <b>${esc(c.watch ?? 0)}</b></div>
      <div class="count-chip info">正常说明 <b>${esc(c.info ?? 0)}</b></div>
      <div class="count-chip ok">可忽略 <b>${esc(c.ok ?? 0)}</b></div>
    </div>
  `;

  const lines = ov.one_minute_read || [];
  if (lines.length) {
    minute.hidden = false;
    minute.innerHTML = `<h3>一分钟读懂</h3><ol>${lines
      .map((x) => `<li>${esc(x)}</li>`)
      .join("")}</ol>`;
  } else {
    minute.hidden = true;
  }

  const legs = plain.legend || [];
  if (legs.length) {
    legend.hidden = false;
    legend.innerHTML = legs
      .map(
        (l) => `<div class="lg-item ${esc(l.level)}">
        <strong>${esc(l.label)}</strong>
        <span>${esc(l.hint)}</span>
      </div>`
      )
      .join("");
  } else {
    legend.hidden = true;
  }

  const findings = plain.findings || [];
  // 默认先展示 risk/watch/info，ok 折叠提示
  const primary = findings.filter((f) => f.level !== "ok");
  const secondary = findings.filter((f) => f.level === "ok");

  let html = primary.map(findingCard).join("");
  if (secondary.length) {
    html += `<details class="finding ok" style="border-left-color: var(--ok)">
      <summary class="f-top" style="cursor:pointer;list-style:none">
        <span class="f-level">可忽略 · ${secondary.length} 条</span>
        <span class="f-title">系统默认项 / 无需处理（点开看）</span>
      </summary>
      <div style="margin-top:10px;display:flex;flex-direction:column;gap:8px">
        ${secondary.map(findingCard).join("")}
      </div>
    </details>`;
  }
  findingsEl.innerHTML =
    html || `<div class="empty">没有生成说明（扫描数据可能不完整）</div>`;

  const cards = plain.exposed_services || [];
  if (cards.length) {
    strip.hidden = false;
    strip.innerHTML = `<h3>局域网可能碰到的服务（速览）</h3>
      <div class="exposed-grid">${cards
        .map(
          (c) => `<div class="exp-card ${esc(c.level)}">
          <div class="p">端口 ${esc(c.port)} · ${esc(c.level_label)}</div>
          <div class="t">${esc(c.title)}</div>
          <div class="w">${esc(c.who || "未知程序")}</div>
          <div class="w" style="margin-top:4px">${esc(c.one_liner || "")}</div>
        </div>`
        )
        .join("")}</div>`;
  } else {
    strip.hidden = true;
  }
}

function findingCard(f) {
  return `<article class="finding ${esc(f.level)}">
    <div class="f-top">
      <span class="f-level">${esc(f.level_label || f.level)}</span>
      <span class="f-cat">${esc(f.category || "")}</span>
      <span class="f-title">${esc(f.title || "")}</span>
    </div>
    <p class="f-meaning">${esc(f.meaning || "")}</p>
    <p class="f-action"><b>要不要管：</b>${esc(f.action || "")}</p>
    ${
      f.detail
        ? `<div class="f-detail">${esc(f.detail)}</div>`
        : ""
    }
  </article>`;
}

function renderKpi(data) {
  const st = data.local?.stats || {};
  const lan = data.lan || {};
  const docker = data.docker || {};
  const shares = data.shares?.shares?.length || 0;
  const printers = data.printers?.printers?.length || 0;
  const cards = [
    { n: st.listen_count ?? 0, l: "监听端口", c: "" },
    { n: st.exposed_count ?? 0, l: "对外暴露", c: "warn" },
    { n: st.outbound_count ?? 0, l: "出网连接", c: "accent" },
    { n: st.process_count ?? 0, l: "监听进程", c: "" },
    { n: lan.alive_hosts ?? 0, l: "局域网主机", c: "ok" },
    {
      n: docker.available ? docker.containers?.length || 0 : "—",
      l: "Docker 容器",
      c: "",
    },
    { n: shares, l: "本机共享", c: "" },
    { n: printers, l: "打印机", c: "" },
  ];
  kpi.innerHTML = cards
    .map(
      (c) =>
        `<div class="card ${c.c}"><div class="n">${esc(c.n)}</div><div class="l">${esc(
          c.l
        )}</div></div>`
    )
    .join("");
}

function renderGraph(topo) {
  const container = $("#graph");
  if (!container || typeof vis === "undefined") return;

  const nodes = new vis.DataSet(
    (topo.nodes || []).map((n) => {
      const color = TYPE_COLOR[n.type] || "#94a3b8";
      const exposed = n.meta?.exposed;
      return {
        id: n.id,
        label: n.label,
        title: `${n.type}: ${n.label}`,
        shape: n.type === "self" ? "hexagon" : n.type === "listen" ? "dot" : "box",
        color: {
          background: color + (n.type === "listen" && exposed === false ? "55" : "cc"),
          border: color,
          highlight: { background: color, border: "#fff" },
        },
        font: { color: "#e7ecf8", size: n.type === "self" ? 16 : 12, face: "Segoe UI" },
        borderWidth: n.type === "self" ? 3 : 1,
        size: n.type === "self" ? 28 : n.type === "listen" ? 12 : 18,
        _meta: n,
      };
    })
  );
  const edges = new vis.DataSet(
    (topo.edges || []).map((e, i) => ({
      id: i,
      from: e.from,
      to: e.to,
      label: e.label || "",
      arrows: e.type === "outbound" ? "to" : undefined,
      color: { color: "rgba(120,140,180,0.45)", highlight: "#5b8cff" },
      font: { color: "#8b97b8", size: 9, strokeWidth: 0 },
      smooth: { type: "continuous" },
    }))
  );

  const options = {
    physics: {
      enabled: $("#chkPhysics")?.checked ?? true,
      solver: "forceAtlas2Based",
      forceAtlas2Based: {
        gravitationalConstant: -45,
        centralGravity: 0.01,
        springLength: 110,
        springConstant: 0.06,
      },
      stabilization: { iterations: 120 },
    },
    interaction: { hover: true, tooltipDelay: 120, multiselect: false },
    edges: { width: 1 },
    layout: { improvedLayout: true },
  };

  if (network) network.destroy();
  network = new vis.Network(container, { nodes, edges }, options);

  network.on("click", (params) => {
    if (!params.nodes.length) {
      nodeDetail.classList.add("hidden");
      return;
    }
    const id = params.nodes[0];
    const node = nodes.get(id);
    const meta = node?._meta || {};
    nodeDetail.classList.remove("hidden");
    nodeDetail.innerHTML = `<strong>${esc(meta.label || id)}</strong>
      <span class="badge">${esc(meta.type)}</span>
      <pre>${esc(JSON.stringify(meta.meta || {}, null, 2))}</pre>`;
  });
}

function renderListen(data) {
  const rows = data.local?.listeners || [];
  const el = $("#tab-listen");
  if (!rows.length) {
    el.innerHTML = `<div class="empty">暂无监听端口</div>`;
    return;
  }
  el.innerHTML = `<table class="data">
    <thead><tr>
      <th>端口</th><th>协议</th><th>绑定</th><th>服务</th><th>进程</th><th>PID</th><th>谁能连</th>
    </tr></thead>
    <tbody>${rows
      .map((r) => {
        const exp = r.loopback_only
          ? `<span class="badge">仅本机</span>`
          : r.exposed
          ? `<span class="badge warn">局域网可能</span>`
          : `<span class="badge">—</span>`;
        return `<tr>
        <td class="mono">${esc(r.port)}</td>
        <td>${esc(r.proto)}</td>
        <td class="mono">${esc(r.ip)}</td>
        <td>${esc(r.service)}</td>
        <td>${esc(r.process || "—")}</td>
        <td class="mono">${esc(r.pid ?? "—")}</td>
        <td>${exp}</td>
      </tr>`;
      })
      .join("")}</tbody></table>`;
}

function renderProc(data) {
  const rows = data.local?.processes_listening || [];
  const el = $("#tab-proc");
  if (!rows.length) {
    el.innerHTML = `<div class="empty">无监听进程</div>`;
    return;
  }
  el.innerHTML = `<table class="data">
    <thead><tr><th>进程</th><th>PID</th><th>端口</th><th>路径</th></tr></thead>
    <tbody>${rows
      .map((r) => {
        const ports = (r.ports || [])
          .map((p) => {
            const tag = p.exposed
              ? `<span class="badge warn">${p.port}/${p.proto}</span>`
              : `<span class="badge">${p.port}/${p.proto}</span>`;
            return tag;
          })
          .join(" ");
        return `<tr>
        <td>${esc(r.name)}</td>
        <td class="mono">${esc(r.pid ?? "—")}</td>
        <td>${ports}</td>
        <td class="mono muted">${esc(r.info?.exe || r.info?.cmdline || "—")}</td>
      </tr>`;
      })
      .join("")}</tbody></table>`;
}

function renderOut(data) {
  const rows = data.local?.outbound || [];
  const remotes = data.local?.remote_summary || [];
  const el = $("#tab-out");
  if (!rows.length) {
    el.innerHTML = `<div class="empty">当前无已建立的出网 TCP 连接</div>`;
    return;
  }
  el.innerHTML = `
    <p class="muted" style="margin:4px 8px 10px">共 ${rows.length} 条连接 · ${remotes.length} 个远端主机</p>
    <table class="data">
    <thead><tr>
      <th>进程</th><th>PID</th><th>本地</th><th>远端</th><th>远端服务</th>
    </tr></thead>
    <tbody>${rows
      .slice(0, 300)
      .map(
        (r) => `<tr>
        <td>${esc(r.process || "—")}</td>
        <td class="mono">${esc(r.pid ?? "—")}</td>
        <td class="mono">${esc(r.local_ip)}:${esc(r.local_port)}</td>
        <td class="mono">${esc(r.remote_ip)}:${esc(r.remote_port)}</td>
        <td>${esc(r.remote_service)}</td>
      </tr>`
      )
      .join("")}</tbody></table>`;
}

function renderLan(data) {
  const lan = data.lan || {};
  const hosts = lan.hosts || [];
  const el = $("#tab-lan");
  if (lan.skipped) {
    el.innerHTML = `<div class="empty">本次未扫描局域网（用「完整扫描」）</div>`;
    return;
  }
  if (!hosts.length) {
    el.innerHTML = `<div class="empty">未发现开放探测端口的主机<br><span class="muted">子网 ${esc(
      (lan.subnet_hints || []).join(", ")
    )}</span></div>`;
    return;
  }
  el.innerHTML = `
    <p class="muted" style="margin:4px 8px 10px">
      发现 ${hosts.length} 台 · 耗时 ${esc(lan.elapsed_s)}s
    </p>
    <table class="data">
    <thead><tr><th>IP</th><th>主机名</th><th>开放服务</th></tr></thead>
    <tbody>${hosts
      .map((h) => {
        const ports = (h.ports || [])
          .map((p) => `<span class="badge ok">${p.port} ${esc(p.service)}</span>`)
          .join(" ");
        return `<tr>
          <td class="mono">${esc(h.ip)}</td>
          <td>${esc(h.hostname || "—")}</td>
          <td>${ports}</td>
        </tr>`;
      })
      .join("")}</tbody></table>`;
}

function renderExtra(data) {
  const el = $("#tab-extra");
  const docker = data.docker || {};
  const shares = data.shares || {};
  const printers = data.printers || {};
  const banners = data.http_banners || [];

  let html = "";

  html += `<h3 style="margin:8px;font-size:0.9rem">Docker</h3>`;
  if (!docker.available) {
    html += `<p class="muted" style="margin:0 8px 12px">${esc(
      docker.error || "不可用"
    )}</p>`;
  } else {
    const rows = docker.containers || [];
    html += `<table class="data"><thead><tr><th>名称</th><th>镜像</th><th>状态</th><th>端口</th></tr></thead><tbody>`;
    html += rows
      .map((c) => {
        const ports = (c.ports || [])
          .filter((p) => p.host_port)
          .map(
            (p) =>
              `<span class="badge">${esc(p.host_port)}→${esc(p.container_port)}/${esc(
                p.proto
              )}</span>`
          )
          .join(" ");
        return `<tr>
          <td>${esc(c.name)}</td>
          <td class="mono">${esc(c.image)}</td>
          <td>${esc(c.state || c.status)}</td>
          <td>${ports || "—"}</td>
        </tr>`;
      })
      .join("");
    html += `</tbody></table>`;
  }

  html += `<h3 style="margin:16px 8px 8px;font-size:0.9rem">本机共享 (SMB)</h3>`;
  const shareRows = shares.shares || [];
  if (!shareRows.length) {
    html += `<p class="muted" style="margin:0 8px 12px">${esc(
      shares.raw_error || "无共享"
    )}</p>`;
  } else {
    html += `<p class="muted" style="margin:0 8px 8px">带 $ 的是系统管理共享，一般不是你主动共享的文件夹。</p>`;
    html += `<table class="data"><thead><tr><th>名称</th><th>类型</th><th>路径</th><th>备注</th></tr></thead><tbody>`;
    html += shareRows
      .map((s) => {
        const kind = s.admin || String(s.name || "").endsWith("$")
          ? `<span class="badge">系统管理共享</span>`
          : `<span class="badge warn">用户共享</span>`;
        return `<tr>
        <td>${esc(s.name)}</td>
        <td>${kind}</td>
        <td class="mono">${esc(s.path)}</td>
        <td class="muted">${esc(s.remark)}</td>
      </tr>`;
      })
      .join("");
    html += `</tbody></table>`;
  }

  html += `<h3 style="margin:16px 8px 8px;font-size:0.9rem">打印机</h3>`;
  if (!(printers.printers || []).length) {
    html += `<p class="muted" style="margin:0 8px 12px">${esc(
      printers.raw_error || "未找到打印机"
    )}</p>`;
  } else {
    html += `<table class="data"><thead><tr><th>名称</th><th>端口</th><th>共享</th><th>驱动</th></tr></thead><tbody>`;
    html += (printers.printers || [])
      .map(
        (p) => `<tr>
        <td>${esc(p.name)} ${p.default ? '<span class="badge ok">默认</span>' : ""}</td>
        <td class="mono">${esc(p.port)}</td>
        <td>${p.shared ? '<span class="badge warn">已共享</span>' : "未共享"} ${esc(
          p.share_name || ""
        )}</td>
        <td class="muted">${esc(p.driver || "")}</td>
      </tr>`
      )
      .join("");
    html += `</tbody></table>`;
  }

  html += `<h3 style="margin:16px 8px 8px;font-size:0.9rem">本机网页服务探测</h3>`;
  if (!banners.length) {
    html += `<p class="muted" style="margin:0 8px 12px">未探测到</p>`;
  } else {
    html += `<table class="data"><thead><tr><th>地址</th><th>状态</th><th>Server</th><th>标题</th></tr></thead><tbody>`;
    html += banners
      .map(
        (b) => `<tr>
        <td class="mono">${esc(b.url)}</td>
        <td>${esc(b.status ?? b.error ?? "—")}</td>
        <td>${esc(b.server || "—")}</td>
        <td>${esc(b.title || "—")}</td>
      </tr>`
      )
      .join("");
    html += `</tbody></table>`;
  }

  el.innerHTML = html;
}

// Tabs
document.querySelectorAll(".tab").forEach((tab) => {
  tab.addEventListener("click", () => {
    document.querySelectorAll(".tab").forEach((t) => t.classList.remove("active"));
    document.querySelectorAll(".tab-pane").forEach((p) => p.classList.remove("active"));
    tab.classList.add("active");
    $("#tab-" + tab.dataset.tab).classList.add("active");
  });
});

$("#btnFull").addEventListener("click", () => scan(true));
$("#btnQuick").addEventListener("click", () => scan(false));
$("#chkPhysics")?.addEventListener("change", () => {
  if (network) {
    network.setOptions({ physics: { enabled: $("#chkPhysics").checked } });
  }
});

$("#detailsBlock")?.addEventListener("toggle", (e) => {
  if (e.target.open && lastData && !graphInited) {
    renderGraph(lastData.topology || { nodes: [], edges: [] });
    graphInited = true;
  }
});

// 打开页面自动扫本机
scan(false);
