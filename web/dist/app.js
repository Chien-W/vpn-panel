"use strict";

let publicBase = "";
let toastTimer = null;

function fmtBytes(b) {
  if (!b || b <= 0) return "0 B";
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let i = 0, v = b;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
  return v.toFixed(i >= 3 ? 2 : 1) + " " + units[i];
}

function toast(msg) {
  const t = document.getElementById("toast");
  t.textContent = msg;
  t.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.remove("show"), 2500);
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function svgEl(tag, attrs, text) {
  const node = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(attrs || {})) node.setAttribute(k, String(v));
  if (text !== undefined) node.textContent = String(text);
  return node;
}

function setServiceBadge(elemId, active) {
  const container = document.getElementById(elemId);
  container.replaceChildren(
    el("i", active ? "dot dot-ok" : "dot dot-off"),
    document.createTextNode(active ? "正常" : "停止")
  );
}

async function apiFetch(url, opts = {}) {
  opts.headers = Object.assign(
    { "Content-Type": "application/json", "X-Requested-With": "vpn-panel" },
    opts.headers || {}
  );
  const res = await fetch(url, opts);
  const data = await res.json().catch(() => ({}));
  if (res.status === 401 && !url.includes("/auth/")) {
    showLogin();
    throw new Error("请重新登录");
  }
  if (!res.ok) throw new Error(data.error || ("HTTP " + res.status));
  return data;
}

function showSetup() {
  document.getElementById("app-view").classList.add("hidden");
  document.getElementById("login-view").classList.add("hidden");
  document.getElementById("setup-view").classList.remove("hidden");
}

function showLogin() {
  if (byId("delete-dialog").open) byId("delete-dialog").close();
  if (byId("usage-dialog").open) byId("usage-dialog").close();
  document.getElementById("app-view").classList.add("hidden");
  document.getElementById("setup-view").classList.add("hidden");
  document.getElementById("login-view").classList.remove("hidden");
}

function showApp(username) {
  overviewTraffic.reset();
  document.getElementById("sb-user").textContent = username;
  document.getElementById("setup-view").classList.add("hidden");
  document.getElementById("login-view").classList.add("hidden");
  document.getElementById("app-view").classList.remove("hidden");
  refreshAll().catch(err => toast("加载数据失败: " + err.message));
}

document.getElementById("setup-form").addEventListener("submit", async e => {
  e.preventDefault();
  const errBox = document.getElementById("setup-err");
  errBox.classList.add("hidden");
  const setup_token = document.getElementById("s-token").value.trim();
  const username = document.getElementById("s-user").value.trim();
  const p1 = document.getElementById("s-pass").value;
  const p2 = document.getElementById("s-pass2").value;
  if (p1.length < 8) {
    errBox.textContent = "密码长度至少为 8 位";
    errBox.classList.remove("hidden");
    return;
  }
  if (p1 !== p2) {
    errBox.textContent = "两次输入的密码不一致";
    errBox.classList.remove("hidden");
    return;
  }
  try {
    const res = await apiFetch("/api/v1/auth/setup", {
      method: "POST",
      body: JSON.stringify({ setup_token, username, password: p1 })
    });
    document.getElementById("s-token").value = "";
    document.getElementById("s-pass").value = "";
    document.getElementById("s-pass2").value = "";
    toast("初始化成功，管理员账号已写入 SQLite3");
    showApp(res.username);
  } catch (err) {
    errBox.textContent = err.message;
    errBox.classList.remove("hidden");
  }
});

document.getElementById("login-form").addEventListener("submit", async e => {
  e.preventDefault();
  const errBox = document.getElementById("login-err");
  errBox.classList.add("hidden");
  try {
    const res = await apiFetch("/api/v1/auth/login", {
      method: "POST",
      body: JSON.stringify({
        username: document.getElementById("l-user").value.trim(),
        password: document.getElementById("l-pass").value
      })
    });
    document.getElementById("l-pass").value = "";
    showApp(res.username);
  } catch (err) {
    errBox.textContent = err.message;
    errBox.classList.remove("hidden");
  }
});

document.getElementById("btn-logout").addEventListener("click", async () => {
  try {
    await apiFetch("/api/v1/auth/logout", { method: "POST" });
    showLogin();
  } catch (err) {
    toast("退出失败: " + err.message);
  }
});

document.querySelectorAll(".nav-item").forEach(btn => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".nav-item").forEach(b => b.classList.remove("active"));
    document.querySelectorAll(".view").forEach(v => v.classList.remove("active"));
    btn.classList.add("active");
    document.getElementById("view-" + btn.dataset.tab).classList.add("active");
    if (btn.dataset.tab === "security") loadAudits();
    if (btn.dataset.tab === "online") refreshIP().catch(err => toast(err.message));
  });
});

const byId = id => document.getElementById(id);
function renderRings(sys) {
  const box = document.getElementById("rings-box");
  box.replaceChildren();
  const items = [
    { l: "CPU", p: sys.cpu_percent || 0, c: "#3b82f6" },
    { l: "内存", p: sys.mem_percent || 0, c: "#10b981" },
    { l: "磁盘", p: sys.disk_percent || 0, c: "#f59e0b" }
  ];
  const r = 22, c = 2 * Math.PI * r;
  items.forEach(it => {
    const off = c * (1 - it.p / 100);
    const wrap = el("div", "ring-wrap");
    const svg = svgEl("svg", { width: 56, height: 56, viewBox: "0 0 56 56" });
    svg.appendChild(svgEl("circle", { cx: 28, cy: 28, r, fill: "none", stroke: "rgba(255,255,255,0.08)", "stroke-width": 5 }));
    svg.appendChild(svgEl("circle", {
      cx: 28, cy: 28, r, fill: "none", stroke: it.c, "stroke-width": 5,
      "stroke-dasharray": c.toFixed(1), "stroke-dashoffset": off.toFixed(1),
      "stroke-linecap": "round", transform: "rotate(-90 28 28)"
    }));
    svg.appendChild(svgEl("text", {
      x: 28, y: 32, "text-anchor": "middle", fill: "#fff",
      "font-size": 11.5, "font-weight": 700, "font-family": "var(--mono)"
    }, it.p + "%"));
    wrap.appendChild(svg);
    wrap.appendChild(el("span", "", it.l));
    box.appendChild(wrap);
  });
}

function createTrafficPanel(prefix = "") {
  const byId = id => document.getElementById(prefix + id);
  let scope = {};
  let range = null;
  let parentRange = null;
  let trafficRequest = 0;

  function openCustom(open) {
    byId("custom-range").classList.toggle("hidden", !open);
    byId("custom-toggle").setAttribute("aria-expanded", String(open));
    if (open) byId("range-start").focus();
  }

  function chooseRange(next, parent = null) {
    loadTraffic(next, parent).catch(err => {
      if (prefix) byId("message").textContent = err.message;
      else toast(err.message);
    });
  }
  document.querySelectorAll("#" + prefix + "range-seg [data-days]").forEach(btn => {
    btn.addEventListener("click", () => {
      openCustom(false);
      chooseRange({ days: Number(btn.dataset.days) });
    });
  });
  byId("custom-toggle").addEventListener("click", () => openCustom(byId("custom-range").classList.contains("hidden")));
  byId("cancel-range").addEventListener("click", () => openCustom(false));
  byId("range-back").addEventListener("click", () => {
    if (parentRange) chooseRange(parentRange);
  });
  byId("custom-range").addEventListener("submit", e => {
    e.preventDefault();
    const start = byId("range-start").value, end = byId("range-end").value;
    if (start > end) {
      const error = "开始时间不能晚于结束时间";
      if (prefix) byId("message").textContent = error;
      else toast(error);
      return;
    }
    chooseRange({ start, end });
  });
  function selectDay(day) {
    if (!range.start) return chooseRange({ day }, range);
    const start = range.start.startsWith(day) ? range.start : day + "T00:00";
    const end = range.end.startsWith(day) ? range.end : day + "T23:59";
    chooseRange({ start, end }, range);
  }
  function renderChart(points, daily, rows) {
    const svg = byId("area-svg");
    const tip = byId("chart-tip");
    svg.replaceChildren();
    tip.textContent = "悬停查看明细";
    if (!points || !points.length) return;
    const W = 700, H = 200, padL = 52, padR = 10, padT = 16, padB = 28;
    const plotW = W - padL - padR, plotH = H - padT - padB;
    const maxV = Math.max(...points.map(p => Math.max(p.downlink_bytes, p.uplink_bytes)), 1024) * 1.15;

    for (let i = 0; i <= 3; i++) {
      const v = (maxV / 3) * i, y = padT + plotH - (v / maxV) * plotH;
      svg.appendChild(svgEl("line", { x1: padL, y1: y, x2: W - padR, y2: y, stroke: "rgba(255,255,255,0.08)", "stroke-dasharray": i === 0 ? "" : "3,3" }));
      svg.appendChild(svgEl("text", { x: padL - 6, y: y + 4, "text-anchor": "end", fill: "#8b95a7", "font-size": 10.5, "font-family": "var(--mono)" }, fmtBytes(v)));
    }

    const targets = svgEl("g");
    const scroller = rows[0].closest(".records-scroll");
    let selected = -1, distance = 0, lastWheel = 0;
    function show(index) {
      if (selected >= 0) {
        targets.children[selected].classList.remove("current");
        rows[selected].classList.remove("current");
      }
      selected = index;
      const hit = targets.children[index], row = rows[index];
      tip.textContent = hit.getAttribute("aria-label");
      hit.classList.add("current");
      row.classList.add("current");
      if (!scroller.clientHeight) return;
      // Keep the page still and account for the sticky table header.
      const top = scroller.getBoundingClientRect().top;
      const header = byId("record-unit").getBoundingClientRect().height;
      const box = row.getBoundingClientRect();
      if (box.top < top + header || box.bottom > top + scroller.clientHeight) {
        scroller.scrollTop += box.top - top + (box.height - header - scroller.clientHeight) / 2;
      }
    }
    const step = plotW / points.length;

    const ptsDl = points.map((p, i) => [padL + (i + 0.5) * step, padT + plotH - (p.downlink_bytes / maxV) * plotH]);
    const ptsUl = points.map((p, i) => [padL + (i + 0.5) * step, padT + plotH - (p.uplink_bytes / maxV) * plotH]);
    const toPath = pts => pts.map((p, i) => (i === 0 ? `M${p[0]},${p[1]}` : `L${p[0]},${p[1]}`)).join(" ");

    svg.appendChild(svgEl("path", { d: toPath(ptsDl), fill: "none", stroke: "#3b82f6", "stroke-width": 2.2 }));
    svg.appendChild(svgEl("path", { d: toPath(ptsUl), fill: "none", stroke: "#10b981", "stroke-width": 2 }));

    points.forEach((p, i) => {
      const [x, yD] = ptsDl[i], [, yU] = ptsUl[i];
      svg.appendChild(svgEl("circle", { cx: x, cy: yD, r: 3.5, fill: "#3b82f6" }));
      svg.appendChild(svgEl("circle", { cx: x, cy: yU, r: 3, fill: "#10b981" }));
      const stride = Math.ceil(points.length / 9);
      if (i === points.length - 1 || (i % stride === 0 && points.length - 1 - i >= stride)) {
        svg.appendChild(svgEl("text", { x, y: H - 8, "text-anchor": "middle", fill: "#a4afc2", "font-size": 10.5, "font-family": "var(--mono)" }, p.label));
      }
      const text = (p.date || p.label) + "  ↓ " + fmtBytes(p.downlink_bytes) + "  ↑ " + fmtBytes(p.uplink_bytes);
      const hit = svgEl("rect", { x: x - step / 2, y: padT, width: step, height: H - padT,
        fill: "transparent", class: daily ? "day-target" : "hour-target", "aria-label": text });
      hit.addEventListener("mouseenter", () => {
        distance = 0;
        show(i);
      });
      hit.addEventListener("focus", () => {
        if (hit.matches(":focus-visible")) show(i);
      });
      if (daily) {
        hit.setAttribute("tabindex", "0");
        hit.setAttribute("role", "button");
        hit.addEventListener("click", e => {
          const index = e.pointerType === "mouse" && selected >= 0 ? selected : i;
          selectDay(points[index].date);
        });
        hit.addEventListener("keydown", e => {
          if (e.key === "Enter" || e.key === " ") {
            e.preventDefault();
            selectDay(p.date);
          }
        });
      } else hit.addEventListener("click", () => show(i));
      targets.appendChild(hit);
    });
    // Wheel down follows the table toward older records. Let the page
    // scroll at either end, and leave horizontal gestures and zoom alone.
    targets.addEventListener("wheel", e => {
      if (e.ctrlKey || e.metaKey || e.shiftKey || Math.abs(e.deltaX) >= Math.abs(e.deltaY)) return;
      const direction = Math.sign(e.deltaY);
      const next = selected - direction;
      if (selected < 0 || next < 0 || next >= points.length) return;
      e.preventDefault();
      if (e.timeStamp - lastWheel > 160 || distance * direction < 0) distance = 0;
      lastWheel = e.timeStamp;
      distance += e.deltaMode ? direction * 48 : e.deltaY;
      if (Math.abs(distance) >= 48) {
        show(next);
        distance = 0;
      }
    }, { passive: false });
    svg.appendChild(targets);
  }
  async function loadTraffic(next = range || { days: 1 }, parent = parentRange) {
    const request = ++trafficRequest;
    const data = await apiFetch("/api/v1/traffic?" + new URLSearchParams({...scope,...next}));
    if (request !== trafficRequest) return;
    const changed = JSON.stringify(next) !== JSON.stringify(range);
    range = next;
    parentRange = parent;
    if (changed || next.start) openCustom(false);
    const { unit, points, start, end, now, zone, earliest } = data;
    const daily = unit === "day";
    const archive = unit === "archive";
    const day = start.slice(0, 10);
    const active = parent || next;
    document.querySelectorAll("#" + prefix + "range-seg button").forEach(btn => {
      const selected = active.day ? false : active.days ? Number(btn.dataset.days) === active.days : btn.id === prefix + "custom-toggle";
      btn.classList.toggle("active", selected);
      btn.setAttribute("aria-pressed", String(selected));
    });
    byId("range-back").classList.toggle("hidden", !parent);
    if (parent) byId("range-back").textContent = parent.days ? "← 返回近 " + parent.days + " 日" : "← 返回自定义范围";
    const fmt = value => value.replace("T", " ");
    const dates = daily ? fmt(start) + " 至 " + fmt(end) : fmt(start) + " 至 " + end.slice(11);
    byId("range-caption").textContent = dates + "  ·  " + zone;
    byId("range-zone").textContent = "服务器时间 " + zone + "，含结束分钟";
    for (const key of ["start", "end"]) {
      const input = byId("range-" + key);
      input.min = earliest + "T00:00";
      input.max = now.slice(0, 10) + "T23:59";
      if (!parent && (changed || !input.value)) input.value = data[key];
    }
    const title = next.days ? "近 " + next.days + " 日" : parent || next.day ? day : "所选时段";
    byId("traffic-total").textContent = title + "上下行总计";
    byId("traffic-heading").textContent = daily ? "每日上下行流量" : archive ? "当日上下行流量" : "每小时上下行流量";
    const old = data.unallocated;
    const hasOld = old && (old.downlink_bytes || old.uplink_bytes);
    if (prefix) {
      byId("message").textContent = "";
      const picker = byId("date");
      picker.min = earliest;
      picker.max = now.slice(0, 10);
      picker.value = daily ? "" : day;
      const note = byId("notice");
      note.classList.toggle("hidden", !hasOld);
      note.textContent = data.partial
        ? "部分日期存在未分时流量，无法归入所选时段。这里只统计可确认的消耗。"
        : "升级前的流量已计入当日总量，明细中单列为未分时。曲线和峰值仅统计有时间记录的流量。";
    }
    const sum = key => points.reduce((total, p) => total + p[key], hasOld && !data.partial ? old[key] : 0);
    const dl = sum("downlink_bytes"), ul = sum("uplink_bytes");
    byId("wk-dl").textContent = fmtBytes(dl);
    byId("wk-ul").textContent = fmtBytes(ul);
    byId("today-total").textContent = "合计 " + fmtBytes(dl + ul);
    byId("plot-help").textContent = daily ? "点击日期或数据点查看当日记录"
      : archive ? "超过 30 日，仅保留当日总量" : "按采样时间汇总";
    for (const [id, key] of [["td-dl","downlink_bytes"], ["td-ul","uplink_bytes"]]) {
      const peak = points.reduce((a, b) => a[key] >= b[key] ? a : b);
      byId(id).textContent = peak[key] && !archive ? peak.label + " 最高 " + fmtBytes(peak[key]) : "";
    }
    byId("records-label").textContent = daily ? "每日记录" : archive ? "当日记录" : "小时记录";
    byId("record-unit").textContent = daily || archive ? "日期" : "时段";
    const details = byId("traffic-records");
    if (changed) details.open = true;
    const tbody = byId("traffic-rows");
    tbody.replaceChildren();
    const rows = points.map(p => {
      const tr = el("tr");
      const cell = tr.appendChild(el("td"));
      if (daily) {
        const button = cell.appendChild(el("button", "day-link", p.date));
        button.addEventListener("click", () => selectDay(p.date));
      } else {
        cell.textContent = archive ? day : p.label + "–" + (p === points.at(-1) ? end.slice(11) : p.label.slice(0, 2) + ":59");
      }
      for (const bytes of [p.downlink_bytes, p.uplink_bytes, p.downlink_bytes + p.uplink_bytes]) {
        tr.appendChild(el("td", "mono", fmtBytes(bytes)));
      }
      return tr;
    });
    // Chart runs oldest first, table shows newest first.
    tbody.append(...[...rows].reverse());
    if (hasOld && !data.partial) {
      const tr = tbody.appendChild(el("tr", "unallocated"));
      tr.appendChild(el("td", "", "未分时"));
      for (const n of [old.downlink_bytes, old.uplink_bytes, old.downlink_bytes + old.uplink_bytes]) {
        tr.appendChild(el("td", "mono", fmtBytes(n)));
      }
    }
    if (changed) tbody.closest(".records-scroll").scrollTop = 0;
    renderChart(points, daily, rows);
  }

  function reset(filter = {}) {
    trafficRequest++;
    range = null;
    parentRange = null;
    scope = filter;
    openCustom(false);
  }
  return {reset, load:loadTraffic, date:day=>chooseRange({day})};
}
const overviewTraffic = createTrafficPanel();

function appendEmptyRow(tbody, cols, msg) {
  const tr = document.createElement("tr");
  const td = el("td", "empty-cell", msg);
  td.colSpan = cols;
  tr.appendChild(td);
  tbody.appendChild(tr);
}

async function copySub(tok, name) {
  const url = `${publicBase}/sub/${tok}`;
  if (navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(url);
      toast(`已复制 ${name} 订阅链接`);
      return;
    } catch {
      // Browsers may deny clipboard access even on a secure origin.
    }
  }
  window.prompt(`请复制 ${name} 的订阅链接`, url);
}

function describeClient(ua) {
  const match = re => ua.match(re)?.[1] || "";
  const version = re => match(re).replaceAll("_", ".");
  const named = (name, v) => v ? name + " " + v : name;
  const apps = [
    ["Clash Verge Rev", /\bclash[-_ ]?verge[-_ ]?rev\b/i],
    ["Clash Verge", /\bclash[-_ ]?verge\b/i],
    ["Clash for Windows", /\bclash[-_ ]?for[-_ ]?windows\b/i],
    ["Clash for Android", /\bclash[-_ ]?for[-_ ]?android\b/i],
    ["Clash Meta", /\bclash[. _-]?meta\b/i],
    ["ClashX Pro", /\bclashx[-_ ]?pro\b/i],
    ...["Shadowrocket", "Stash", "Surge", "Loon", "FlClash", "ClashX", "Mihomo", "Clash",
      "sing-box", "Hiddify", "v2rayN", "v2rayNG", "Quantumult X", "Quantumult", "NekoBox",
      "Edge", "Firefox", "Chrome", "Safari", "curl", "Wget"].map(name =>
        [name, new RegExp("\\b" + (name === "Edge" ? "Edg" : name) + "\\b", "i")])
  ];
  let app = "", library = "";
  for (const [name, pattern] of apps) {
    const token = pattern.exec(ua);
    if (!token) continue;
    const rest = ua.slice(token.index + token[0].length);
    const v = name === "Safari" ? version(/Version\/([\d.]+)/i) : rest.match(/^[/ ]v?(\d[\w.+-]*)/i)?.[1];
    app = named(name, v);
    break;
  }
  if (!app) library = match(/\b((?:python-requests|Python-urllib|aiohttp|okhttp|Go-http-client|Dart|axios|CFNetwork)(?:\/[\w.+-]+)?)/i);

  let model = match(/\b((?:iPhone|iPad|iPod)\d+,\d+)\b/i);
  let os = "";
  if (/iPhone|iPad|iPod/i.test(ua)) {
    os = named(/iPad/i.test(ua) ? "iPadOS" : "iOS", version(/\bOS[ /]([\d._]+)/i));
    model ||= match(/\b(iPhone|iPad|iPod)\b/i);
  } else if (/Android/i.test(ua)) {
    os = named("Android", version(/Android[ /]([\d.]+)/i));
    model = match(/;\s*([^;()]{2,50}?)\s+Build\//i);
  } else if (/Windows NT/i.test(ua)) {
    os = named("Windows", version(/Windows NT ([\d.]+)/i) ? "NT " + version(/Windows NT ([\d.]+)/i) : "");
  } else if (/Macintosh|Mac OS X|macOS/i.test(ua)) {
    os = named("macOS", version(/(?:Mac OS X|macOS)[ /]([\d._]+)/i));
  } else if (/Linux/i.test(ua)) os = "Linux";
  else if (/Darwin\//i.test(ua)) os = named("Darwin", version(/Darwin\/([\d.]+)/i));
  return { app, library, os, model };
}

function modelName(model) {
  return model === "iPhone15,2" ? "iPhone 14 Pro (iPhone15,2)" : model;
}

function activityCell(row, title, sub, mono = false) {
  const cell = row.appendChild(el("td"));
  cell.appendChild(el("div", mono ? "mono" : "", title));
  if (sub) cell.appendChild(el("div", "ip-sub muted", sub));
  return cell;
}

function renderIP(on) {
  monitorView(on);
  renderFetches(on);
}

function renderFetches(on) {
  const tbody = byId("online-tbody");
  const id = sourceDevice || Number(byId("monitor-device").value);
  const device = (on.devices || []).find(d => d.id === id);
  const cutoff = (on.source_now_ms || Date.now()) - sourceDays * 86400000;
  const rows = (on.sessions || []).filter(row =>
    (!id || row.device_id === id) && Date.parse(row.last_seen_at) >= cutoff
  );
  const count = new Set(rows.map(row => row.client_ip)).size;
  const title = device ? device.user + " / " + device.label : "全部设备";
  byId("ip-total").textContent = "订阅来源 · " + title + " · " + count + " 个独立 IP";
  byId("online-summary").textContent = rows.length + " 条来源记录";
  byId("clear-source").classList.toggle("hidden", !id);
  byId("more-sources").classList.toggle("hidden", rows.length <= sourceLimit);
  const expanded = new Set(Array.from(tbody.querySelectorAll(".ip-detail:not([hidden])"),r => r.dataset.key));
  tbody.replaceChildren();
  if (!rows.length) appendEmptyRow(tbody, 6, "近 " + sourceDays + " 天没有订阅拉取记录");
  const time = value => new Date(value).toLocaleString("zh-CN", {hour12:false});
  rows.slice(0,sourceLimit).forEach((row, i) => {
    const tr = el("tr", "ip-item");
    const sub = row.protocol === "sub-fetch";
    const { app, library, os, model } = describeClient(row.client_ua || "");
    const source = row.client_ip === "::1" || row.client_ip.startsWith("127.") ? "本机拉取" : "订阅拉取";
    activityCell(tr, row.username, sub ? row.device_label || source : row.protocol);
    activityCell(tr, row.client_ip, networkName(row), true);
    activityCell(tr, app || "应用未知", [library, os, modelName(model)].filter(Boolean).join(" · ") || "系统未提供");
    const times = row.first_seen_at ? row.fetch_count : "≥ " + row.fetch_count;
    activityCell(tr, sub ? times : "—", "", true);
    const first = row.first_seen_at ? "首次 " + time(row.first_seen_at) : "首次时间未知";
    activityCell(tr, time(row.last_seen_at), sub ? first : "", true);
    const button = tr.appendChild(el("td")).appendChild(el("button", "day-link", "详情"));
    const detail = el("tr", "ip-detail");
    detail.id = "ip-details-" + i;
    detail.hidden = true;
    const cell = detail.appendChild(el("td"));
    cell.colSpan = 6;
    const field = (name, value) => {
      const pair = cell.appendChild(el("div"));
      pair.appendChild(el("span", "muted", name));
      pair.appendChild(el("span", "", value || "未提供"));
    };
    if (sub) field("订阅设备", row.device_label || source);
    field("客户端", app || "无法识别");
    if (library) field("请求库", library);
    field("系统", os);
    field("设备型号", modelName(model));
    const ua = row.client_ua || "";
    for (const part of ["Darwin", "CFNetwork"]) {
      const version = ua.match(new RegExp(part + "/([0-9.]+)"));
      if (version) field(part, version[1]);
    }
    if (row.self) field("地址类型","服务器自身地址，无法判断设备所在地");
    field("出口归属地", row.geo_label);
    field("网络运营商", row.isp);
    field("User-Agent", row.client_ua);
    button.setAttribute("aria-expanded", "false");
    button.setAttribute("aria-controls", detail.id);
    button.addEventListener("click", () => {
      detail.hidden = !detail.hidden;
      tr.classList.toggle("expanded", !detail.hidden);
      button.setAttribute("aria-expanded", String(!detail.hidden));
      button.textContent = detail.hidden ? "详情" : "收起";
    });
    detail.dataset.key = JSON.stringify([row.device_id,row.client_ip,row.client_ua]);
    tbody.append(tr, detail);
    if (expanded.has(detail.dataset.key)) button.click();
  });
}

async function refreshIP() {
  renderIP(await apiFetch("/api/v1/online"));
}
document.getElementById("refresh-ip").addEventListener("click", () => refreshIP().catch(err => toast(err.message)));

const expandedDevices = new Set();
const gatewayNotice = "仅更新相关凭据，不重启共享节点。撤销后，Hysteria2 会断开对应会话，Xray 已建立的连接可能持续到关闭。";

function confirmRemoval(u, device) {
  const dialog = byId("delete-dialog");
  const cancel = byId("delete-cancel");
  const submit = byId("delete-confirm");
  const error = byId("delete-error");
  const action = device ? "删除设备" : "删除用户";
  const target = device ? u.username + " / " + device.label : u.username;
  byId("delete-title").textContent = action + "「" + target + "」？";
  byId("delete-detail").textContent = device
    ? (device.primary ? "原始订阅链接" : "此设备的订阅链接") + "和节点凭据将永久失效。使用这份配置的客户端无法新建连接。账号及其他设备保留。"
    : "此账号及其全部 " + (u.devices || []).length + " 台设备将被删除，所有订阅链接和节点凭据将永久失效。";
  cancel.disabled = submit.disabled = false;
  submit.textContent = "确认" + action;
  error.textContent = "";
  cancel.onclick = () => dialog.close();
  dialog.oncancel = event => { if (submit.disabled) event.preventDefault(); };
  submit.onclick = async () => {
    if (submit.disabled || !dialog.open) return;
    cancel.disabled = submit.disabled = true;
    submit.textContent = "正在删除…";
    error.textContent = "";
    try {
      await apiFetch("/api/v1/users/" + u.id + (device ? "/devices/" + device.id : ""), {method:"DELETE"});
    } catch (err) {
      error.textContent = err.message;
      cancel.disabled = submit.disabled = false;
      submit.textContent = "确认" + action;
      return;
    }
    if (!device) expandedDevices.delete(u.id);
    dialog.close();
    toast("已删除「" + target + "」");
    await refreshAll().catch(() => toast("删除已完成，请刷新页面查看最新状态"));
  };
  dialog.showModal();
}

function devicePanel(u) {
  const row = el("tr", "device-panel");
  const cell = row.appendChild(el("td"));
  cell.colSpan = 5;
  row.hidden = !expandedDevices.has(u.id);
  row.id = "devices-" + u.id;
  const top = cell.appendChild(el("div", "device-tools"));
  const form = top.appendChild(el("form", "device-tools"));
  const input = form.appendChild(el("input", "input"));
  input.placeholder = "设备名称，如工作电脑";
  input.setAttribute("aria-label", "设备名称");
  input.maxLength = 48;
  input.required = true;
  form.appendChild(el("button", "btn btn-primary", "新增设备"));
  const status = top.appendChild(el("span", "muted"));
  const mutate = async (device, data, message) => {
    if (message && !confirm(message + "\n" + gatewayNotice)) return;
    cell.querySelectorAll("button,input").forEach(b => b.disabled = true);
    status.textContent = message ? "正在同步线路，请稍候…" : "正在保存…";
    const path = "/api/v1/users/" + u.id + "/devices";
    try {
      await apiFetch(device ? path + "/" + device.id : path, {
        method: device ? "PATCH" : "POST", body: JSON.stringify(data)
      });
      status.textContent = "已保存";
      toast(device ? "已更新设备" : "设备已创建，请复制该设备的订阅链接");
    } catch (err) {
      status.textContent = err.message;
      cell.querySelectorAll("button,input").forEach(b => b.disabled = false);
      return;
    }
    await refreshAll().catch(() => toast("变更已保存，请刷新页面查看最新状态"));
  };
  form.addEventListener("submit", e => {
    e.preventDefault();
    const label = input.value.trim();
    if (label) mutate(null, { label }, "为「" + label + "」创建独立订阅和节点凭据？");
  });
  if (!u.devices?.length) cell.appendChild(el("div", "muted device-note", "暂无设备，可在上方新增设备。"));
  for (const d of u.devices || []) {
    const line = cell.appendChild(el("div", "device-line"));
    line.appendChild(el("strong", "", d.label));
    const active = d.enabled && u.enabled;
    line.appendChild(el("span", "tag" + (active ? " tag-ok" : ""), !d.enabled ? "已禁用" : active ? "已启用" : "账号停用"));
    const action = (title, fn, danger = false) => {
      const b = line.appendChild(el("button", danger ? "btn btn-danger" : "btn", title));
      b.addEventListener("click", fn);
      return b;
    };
    action("复制订阅", async () => {
      try {
        const link = await apiFetch("/api/v1/users/" + u.id + "/devices/" + d.id + "/link", { method: "POST" });
        if (!link.sub_token) throw new Error("未获取到订阅链接");
        await copySub(link.sub_token, d.label);
      } catch (err) { toast(err.message); }
    }).disabled = !active;
    action("改名", () => {
      const label = prompt("设备名称", d.label)?.trim();
      if (label && label !== d.label) mutate(d, { label });
    });
    action("换密", () => mutate(d, {renew:true},
      "更换「" + d.label + "」的链接和所有节点凭据？旧配置将永久失效，需要重新导入。"), true);
    action(d.enabled ? "禁用" : "启用", () => mutate(d, {enabled:!d.enabled}, d.enabled
      ? "禁用「" + d.label + "」？共用此配置的客户端将无法新建连接。"
      : "恢复「" + d.label + "」的原有凭据？账号也需启用才能使用。"), d.enabled);
    const remove = action("删除", () => confirmRemoval(u, d), true);
    remove.classList.add("delete-action");
    remove.setAttribute("aria-label", "删除设备 " + u.username + " / " + d.label);
  }
  cell.appendChild(el("div", "muted device-note", "每台设备请单独导入自己的链接。共用一条链接的客户端会一起停用，换密后须重新导入。"));
  return row;
}

async function refreshAll() {
  const [ov, us, on] = await Promise.all([
    apiFetch("/api/v1/overview"),
    apiFetch("/api/v1/users"),
    apiFetch("/api/v1/online"),
    loadAudits()
  ]);
  publicBase = us.public_base_url || location.origin;

  document.getElementById("sampling").textContent = "每 " + ov.interval_seconds + " 秒采样 · ";
  document.getElementById("os-arch").textContent = ov.system.os_arch || "-";
  setServiceBadge("svc-xray", ov.system.xray_active);
  setServiceBadge("svc-xray-secondary", ov.system.xray_secondary_active);
  setServiceBadge("svc-hy2", ov.system.hysteria_active);
  document.getElementById("svc-mem").textContent = (ov.system.panel_mem_mb || 0).toFixed(1) + " MB";
  document.getElementById("b-users").textContent = String((us.users || []).length);



  renderRings(ov.system);
  await overviewTraffic.load();

  // Users table (100% DOM-safe, zero innerHTML)
  const uTbody = document.getElementById("users-tbody");
  uTbody.replaceChildren();
  const userList = us.users || [];
  if (!userList.length) {
    appendEmptyRow(uTbody, 5, "暂无用户，点击右上角「+ 新建用户」创建");
  } else {
    userList.forEach(u => {
      const tr = document.createElement("tr");

      const tdUser = document.createElement("td");
      tdUser.appendChild(el("strong", "", u.username));
      tdUser.appendChild(el("div", "sub-note", u.note || u.display_name || ""));
      tr.appendChild(tdUser);

      tr.appendChild(el("td", "mono", `↓${fmtBytes(u.today_down_bytes)} · ↑${fmtBytes(u.today_up_bytes)}`));

      const mTot = fmtBytes((u.month_down_bytes || 0) + (u.month_up_bytes || 0));
      const qTxt = u.monthly_quota_gb > 0 ? `${mTot} / ${u.monthly_quota_gb} GiB` : `${mTot} / 不限`;
      tr.appendChild(el("td", "mono", qTxt));

      const tdSwitch = document.createElement("td");
      const lbl = el("label", "switch");
      const chk = document.createElement("input");
      chk.type = "checkbox";
      chk.checked = Boolean(u.enabled);
      chk.addEventListener("change", async () => {
        if (!confirm((chk.checked ? "恢复账号下已启用的设备？" : "停用该账号下所有设备？") + "\n" + gatewayNotice)) {
          chk.checked = u.enabled;
          return;
        }
        chk.disabled = true;
        try {
          await apiFetch(`/api/v1/users/${u.id}`, { method: "PATCH", body: JSON.stringify({ enabled: chk.checked }) });
          toast(`${u.username} 已${chk.checked ? "启用" : "禁用"}`);
          await refreshAll();
        } catch (err) {
          toast("更新失败: " + err.message);
          await refreshAll().catch(() => {});
        }
      });
      lbl.appendChild(chk);
      lbl.appendChild(el("span", "slider"));
      tdSwitch.appendChild(lbl);
      tr.appendChild(tdSwitch);

      const tdAct = el("td", "text-right");
      const panel = devicePanel(u);
      const actions = tdAct.appendChild(el("div","user-actions"));
      const button = actions.appendChild(el("button","btn","管理设备 (" + (u.devices || []).length + ")"));
      const remove = actions.appendChild(el("button","btn btn-danger","删除用户"));
      remove.setAttribute("aria-label", "删除用户 " + u.username);
      remove.addEventListener("click", () => confirmRemoval(u));
      button.setAttribute("aria-controls",panel.id);
      button.setAttribute("aria-expanded",String(!panel.hidden));
      button.addEventListener("click", () => {
        panel.hidden = !panel.hidden;
        if (panel.hidden) expandedDevices.delete(u.id);
        else expandedDevices.add(u.id);
        button.setAttribute("aria-expanded",String(!panel.hidden));
      });
      tr.appendChild(tdAct);
      uTbody.append(tr, panel);
    });
  }

  renderIP(on);

}

const auditActions = {
  "auth.login":"管理员登录", "auth.setup":"初始化管理员", "auth.logout":"退出登录",
  "user.create":"新增用户", "user.delete":"删除用户", "user.update":"修改用户",
  "user.enable":"启用用户", "user.disable":"禁用用户", "device.create":"新增设备",
  "device.update":"修改设备", "device.rename":"设备改名", "device.enable":"启用设备",
  "device.disable":"禁用设备", "device.delete":"删除设备", "sub.create":"创建订阅链接", "sub.reset":"重置订阅链接",
  "sub.renew":"设备换密", "sub.view":"获取订阅链接", "security.unban":"手动解封"
};
const auditReasons = {
  invalid_credentials:"用户名或密码错误（旧记录）", wrong_password:"密码错误",
  unknown_admin:"管理员账号不存在", auth_unavailable:"账号校验服务异常",
  rate_limited:"请求过于频繁", ip_banned:"来源 IP 或网段已被临时封禁",
  already_initialized:"管理员已初始化，不能重复设置",
  setup_required:"管理员尚未初始化", invalid_setup_token_or_pw:"初始化令牌无效或密码不符合要求",
  setup_rate_limited:"初始化请求过于频繁或来源已封禁", rate_limited_or_banned:"登录过于频繁或来源已封禁",
  not_authenticated:"未登录或会话已过期", missing_header:"缺少请求校验头",
  invalid_request:"请求格式或参数无效", not_found:"操作对象不存在或不可用",
  duplicate_user:"用户名已存在", duplicate_device:"该用户已有同名设备",
  change_failed:"变更未完成", audit_failed:"无法写入审计记录，操作已取消",
  sync_failed:"线路同步或数据库提交失败"
};
let auditRequest = 0, auditPages = [0], auditNext = 0;
async function loadAudits(pages = [0]) {
  const request = ++auditRequest;
  const params = new URLSearchParams({
    category: byId("audit-category").value, status: byId("audit-status").value,
    q: byId("audit-query").value.trim(), before: pages.at(-1)
  });
  try {
    const sec = await apiFetch("/api/v1/security/audits?" + params);
    if (request !== auditRequest) return;
    auditPages = pages;
    renderSecurity(sec);
  } catch (err) {
    if (request !== auditRequest) return;
    byId("audit-count").textContent = "加载失败";
    byId("audit-prev").disabled = byId("audit-next").disabled = true;
    byId("audits-tbody").replaceChildren();
    appendEmptyRow(byId("audits-tbody"), 6, err.message);
  }
}
byId("audit-filters").addEventListener("submit", e => { e.preventDefault(); loadAudits(); });
for (const key of ["category", "status"]) byId("audit-" + key).addEventListener("change", () => loadAudits());
byId("audit-query").addEventListener("input", () => {
  byId("audit-prev").disabled = byId("audit-next").disabled = true;
  if (!byId("audit-query").value) loadAudits();
});
byId("audit-reset").addEventListener("click", () => { byId("audit-filters").reset(); loadAudits(); });
byId("audit-refresh").addEventListener("click", () => loadAudits());
byId("audit-prev").addEventListener("click", () => loadAudits(auditPages.slice(0,-1)));
byId("audit-next").addEventListener("click", () => loadAudits([...auditPages, auditNext]));

function renderSecurity(sec) {
  byId("b-bans").textContent = String((sec.bans || []).length);
  const bTbody = document.getElementById("bans-tbody");
  bTbody.replaceChildren();
  const banList = sec.bans || [];
  if (!banList.length) {
    appendEmptyRow(bTbody, 4, "当前无封禁 IP");
  } else {
    banList.forEach(b => {
      const tr = document.createElement("tr");
      tr.appendChild(el("td", "mono", b.client_ip));
      tr.appendChild(el("td", "mono", String(b.fail_count)));
      tr.appendChild(el("td", "mono", b.banned_until ? new Date(b.banned_until).toLocaleString() : "-"));
      const tdA = el("td", "text-right");
      const btnUnban = el("button", "btn", "解封");
      btnUnban.addEventListener("click", async () => {
        try {
          await apiFetch(`/api/v1/security/bans/${encodeURIComponent(b.client_ip)}`, { method: "DELETE" });
          toast(`已解封 ${b.client_ip}`);
          await refreshAll();
        } catch (err) { toast("解封失败: " + err.message); }
      });
      tdA.appendChild(btnUnban);
      tr.appendChild(tdA);
      bTbody.appendChild(tr);
    });
  }

  const tbody = byId("audits-tbody");
  tbody.replaceChildren();
  const rows = sec.audits || [];
  if (!rows.length) appendEmptyRow(tbody, 6, "没有符合条件的审计记录");
  for (const a of rows) {
    const row = tbody.appendChild(el("tr"));
    const time = row.appendChild(el("td", "mono", new Date(a.created_at).toLocaleString("zh-CN", {hour12:false})));
    time.appendChild(el("div", "sub-note", a.client_ip));
    row.append(el("td", "", a.username || "—"), el("td", "", auditActions[a.action] || "其他操作"), el("td", "", a.target || "—"));
    row.appendChild(el("td")).appendChild(el("span", a.success ? "tag tag-ok" : "tag tag-err", a.success ? "成功" : "失败"));
    const info = row.appendChild(el("td")).appendChild(el("details"));
    const success = a.detail || (a.action === "auth.login" ? "登录成功" : "操作成功");
    info.appendChild(el("summary", "", a.success ? success : auditReasons[a.reason] || "未记录具体原因"));
    if (!a.success && a.detail) info.appendChild(el("div", "sub-note", a.detail));
    info.appendChild(el("div", "sub-note mono", "#" + a.id + " · " + (a.reason || "—")));
    info.appendChild(el("div", "sub-note", a.user_agent || "未提供客户端信息"));
  }
  auditNext = rows.at(-1)?.id || 0;
  byId("audit-prev").disabled = auditPages.length === 1;
  byId("audit-next").disabled = !sec.more;
  byId("audit-count").textContent = "第 " + auditPages.length + " 页 · 本页 " + rows.length + " 条";
  if (tbody.closest) tbody.closest(".audit-scroll").scrollTop = 0;
}

document.getElementById("btn-open-add").addEventListener("click", () => {
  document.getElementById("add-drawer").classList.toggle("open");
});

document.getElementById("btn-create").addEventListener("click", async () => {
  const username = document.getElementById("f-user").value.trim().toLowerCase();
  if (!username) return toast("请输入用户名");
  try {
    await apiFetch("/api/v1/users", {
      method: "POST",
      body: JSON.stringify({
        username,
        display_name: username,
        note: document.getElementById("f-note").value.trim(),
        monthly_quota_gb: Number(document.getElementById("f-quota").value) || 0
      })
    });
    document.getElementById("f-user").value = "";
    document.getElementById("f-note").value = "";
    document.getElementById("f-quota").value = "";
    document.getElementById("add-drawer").classList.remove("open");
    toast(`已创建用户 ${username}`);
    await refreshAll();
  } catch (err) {
    toast("创建失败: " + err.message);
  }
});

initMonitor();

// Boot
fetch("/api/v1/auth/me").then(async r => {
  const data = await r.json().catch(() => ({}));
  if (r.ok && data.authenticated) {
    showApp(data.username);
  } else if (data.needs_setup) {
    showSetup();
  } else {
    showLogin();
  }
}).catch(() => showLogin());
