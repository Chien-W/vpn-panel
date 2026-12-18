"use strict";

let monitorMode = "overview", monitorData, monitorRefreshFailed = false;
let sourceDevice = 0, sourceDays = 7;
const sourcePage = 100;
let sourceLimit = sourcePage;

function selectSource(id) {
  sourceDevice = id;
  sourceLimit = sourcePage;
  document.querySelectorAll("#monitor-body .source-row").forEach(row => {
    const selected = Number(row.dataset.device) === id;
    row.classList.toggle("source-selected", selected);
    row.querySelector("button").setAttribute("aria-pressed", String(selected));
  });
  renderFetches(monitorData);
}

const deviceStates = {
  online: ["在线", "本次采样发现活跃连接"],
  offline: ["离线", "曾观测到连接，本次未发现活跃连接"],
  never: ["从未连接", "自监控启用以来未采样到连接，短连接可能遗漏"],
  pending: ["待确认", "采样已过期或连接数据不完整"],
  disabled: ["已禁用", "该用户或设备已禁用"]
};

function deviceState(d, active, uncertain) {
  if (!d.enabled) return "disabled";
  if (active.has(d.id)) return "online";
  if (uncertain) return "pending";
  return d.last || d.first ? "offline" : "never";
}

const routeNames = {
  "xray-main": "Xray · 主实例", "xray-secondary": "Xray · 辅助线路",
  "hy-primary": "Hysteria2 · 主线路", "hy-secondary": "Hysteria2 · 辅助线路"
};
function stamp(epoch) {
  return epoch ? new Date(epoch * 1000).toLocaleString("zh-CN", {hour12:false}) : "—";
}
function spanTime(seconds) {
  const h = Math.floor(seconds / 3600), m = Math.floor(seconds / 60) % 60;
  return (h ? h + " 小时 " : "") + (m ? m + " 分 " : "") + (h ? "" : seconds % 60 + " 秒");
}
function networkName(row) {
  const labels = [row.self && "服务器自身", row.geo_label || row.geo, row.isp].filter(Boolean);
  return labels.join(" · ") || "归属地未知";
}
function monitorView(on) {
  monitorRefreshFailed = false;
  monitorData = on;
  const devices = (on.devices || []).filter(d => !d.deleted);
  if (!devices.some(d => d.id === sourceDevice)) sourceDevice = 0;
  byId("b-online").textContent = String(devices.length);
  renderMonitor();
}
function updateMonitorPickers(on, devices) {
  const picker = byId("monitor-device");
  const chosen = picker.value;
  const options = devices.map(d => new Option(d.user + " / " + d.label, String(d.id)));
  picker.replaceChildren(new Option("全部设备", ""), ...options);
  if (devices.some(d => String(d.id) === chosen)) picker.value = chosen;
  const userPicker = byId("usage-user");
  const uid = userPicker.value;
  const users = on.user_totals || [];
  userPicker.replaceChildren(new Option("全部用户",""), ...users.map(u=>new Option(u.user,String(u.user_id))));
  if (users.some(u => String(u.user_id) === uid)) userPicker.value = uid;
}
function renderMonitor() {
  if (!monitorData) return;
  const { monitor: m, connections, sessions, interval } = monitorData;
  const history = monitorMode === "bytes" || monitorMode === "history";
  const devices = (monitorData.devices || []).filter(d => history || !d.deleted);
  updateMonitorPickers(monitorData, devices);
  const id = Number(byId("monitor-device").value);
  const grouped = monitorMode === "bytes" && usageGroup === "user";
  const uid = Number(byId("usage-user").value);
  const selection = (devices || []).filter(d => grouped ? !uid || d.user_id === uid : !id || d.id === id);
  byId("monitor-device").classList.toggle("hidden",grouped);
  byId("usage-user").classList.toggle("hidden",!grouped);
  byId("usage-group").classList.toggle("hidden",monitorMode !== "bytes");
  const lookup = new Map(selection.map(d => [d.id,d]));
  const records = (connections || []).filter(c => lookup.has(c.device_id));
  const stale = monitorRefreshFailed || !m.at || Date.now() / 1000 - m.at > interval * 2 + 15;
  const live = stale ? [] : records.filter(c => lookup.get(c.device_id).enabled && c.active && c.seen >= m.at - interval);
  const active = new Set(live.map(c => c.device_id));
  const missing = m.missing || [];
  const uncertain = stale || missing.some(v => v.includes("在线状态") || v === "连接历史");
  const alerts = [];
  if (monitorRefreshFailed) alerts.push("刷新失败，在线状态待确认");
  else if (stale) alerts.push(m.at ? "采样已过期，在线状态待确认" : "等待首次采样");
  if (missing.length) alerts.push("采集不完整 · " + missing.join("、"));
  const totals = [0,0];
  let measured = false;
  for (const d of selection) {
    if (d.deleted) continue;
    const addresses = new Set(live.filter(c => c.device_id === d.id && c.ip && !c.self).map(c => c.ip));
    if (addresses.size > 1) alerts.push(d.user + " / " + d.label + " 同时出现 " + addresses.size + " 个来源 IP，可能与双栈、切网或共享凭据有关");
    const rate = m.rates?.[d.id];
    if (rate) {
      measured = true;
      totals[0] += rate[0];
      totals[1] += rate[1];
    }
  }
  byId("monitor-time").textContent = "每 " + interval + " 秒采样 · 更新于 " + stamp(m.at);
  const alertBox = byId("monitor-alert");
  alertBox.classList.toggle("hidden", !alerts.length);
  alertBox.textContent = alerts.join("。");
  const speed = b => measured && !stale ? fmtBytes(b) + "/s" : "—";
  const stats = byId("monitor-stats");
  stats.replaceChildren();
  for (const [name,value] of [["在线凭据", (uncertain ? (active.size ? "≥ " + active.size : "—") : active.size) + " / " + selection.filter(d=>!d.deleted).length],
    ["下行速率",speed(totals[1])],["上行速率",speed(totals[0])]]) {
    const box = stats.appendChild(el("div","card"));
    box.append(el("div","muted",name),el("strong","mono",value));
  }
  const mode = monitorMode;
  const columns = {
    overview:["设备 / 用户","状态","最近拉取客户端","首次观测","最近观测"],
    live:["设备 / 用户","协议与线路","连接来源 IP","在线规模","连续观测"],
    bytes:[grouped ? "用户 / 设备数" : "用户 / 设备","速率","今日","本月","累计"],
    history:["设备 / 用户","协议与线路","连接来源 IP","起止时间","连续观测"]
  };
  const notes = {
    overview:"点击设备行筛选下方订阅来源，再点一次取消。在线状态按节点采样判断，短连接可能遗漏。拉取订阅不代表已连接。",
    live:"Xray 按实例列出活跃 IP，主实例的多个入口无法细分。Hysteria2 按线路统计客户端实例。地址可能属于中转节点。",
    bytes:"点击任意一行查看每日趋势和指定时段明细。"+ (grouped ? "用户总量包含启用设备监控前的账号流量。" : "设备流量从启用设备监控时开始累计。"),
    history:"保留 30 天内最近 300 条已结束记录和当前连接。按同一凭据、线路和 IP 连续采样估算，短连接可能遗漏。"
  };
  byId("monitor-note").textContent = notes[mode];
  byId("fetch-card").classList.toggle("hidden", mode !== "overview");
  document.querySelectorAll("#monitor-tabs button").forEach(b => {
    b.classList.toggle("active", b.dataset.mode === mode);
    b.setAttribute("aria-pressed", String(b.dataset.mode === mode));
  });
  const head = el("tr");
  for (const name of columns[mode]) head.appendChild(el("th","",name));
  byId("monitor-head").replaceChildren(head);
  const body = byId("monitor-body");
  body.replaceChildren();
  function deviceRow(d) {
    const tr = body.appendChild(el("tr"));
    if (mode === "bytes") {
      tr.className = "source-row";
      const cell = tr.appendChild(el("td"));
      const button = cell.appendChild(el("button", "source-name", d.user));
      button.setAttribute("aria-haspopup", "dialog");
      button.setAttribute("aria-label", "查看流量明细 " + d.user + (grouped ? "" : " / " + d.label));
      cell.appendChild(el("div", "ip-sub muted", grouped ? d.count + " 台设备" : d.label));
      tr.addEventListener("click", () => showUsage(d, grouped));
      return tr;
    }
    if (mode !== "overview") {
      activityCell(tr,d.label,d.user);
      return tr;
    }
    const selected = sourceDevice === d.id;
    tr.dataset.device = String(d.id);
    tr.className = selected ? "source-row source-selected" : "source-row";
    const cell = tr.appendChild(el("td"));
    const button = cell.appendChild(el("button","source-name",d.label));
    button.setAttribute("aria-pressed",String(selected));
    button.setAttribute("aria-label","筛选订阅来源 " + d.user + " / " + d.label);
    button.setAttribute("aria-controls","fetch-card");
    cell.appendChild(el("div","ip-sub muted",d.user));
    tr.addEventListener("click", () => selectSource(sourceDevice === d.id ? 0 : d.id));
    return tr;
  }
  if (mode === "overview" || mode === "bytes") {
    const rows = grouped ? usageRows((monitorData.user_totals || []).filter(u=>!uid || u.user_id === uid), selection, m.rates) : selection;
    for (const d of rows) {
      const tr = deviceRow(d);
      if (mode === "bytes") {
        const rate = !stale && !d.deleted && (grouped ? d.rate : m.rates?.[d.id]);
        activityCell(tr,rate ? "↓ " + speed(rate[1]) : "—",rate ? "↑ " + speed(rate[0]) : "",true);
        for (const pair of [d.today,d.month,d.total]) {
          activityCell(tr, "↓ " + fmtBytes(pair[1]), "↑ " + fmtBytes(pair[0]),true);
        }
        continue;
      }
      const found = (sessions || []).find(r => r.device_id === d.id);
      const info = describeClient(found?.client_ua || "");
      const state = deviceState(d, active, uncertain);
      const [label, explanation] = deviceStates[state];
      const badge = tr.appendChild(el("td")).appendChild(el("span", "tag device-state state-" + state, label));
      badge.title = explanation;
      activityCell(tr,info.app || info.library || "未识别",[info.os,modelName(info.model)].filter(Boolean).join(" · "));
      activityCell(tr,stamp(d.first),"",true);
      activityCell(tr,stamp(d.last),"",true);
    }
  } else {
    for (const c of mode === "live" ? live : records) {
      const tr = deviceRow(lookup.get(c.device_id));
      activityCell(tr,routeNames[c.source] || c.source);
      activityCell(tr,c.ip || "来源未确认",c.ip ? networkName(c) : "",true);
      if (mode === "live") activityCell(tr,c.peers ? c.peers + " 个客户端" : "1 个活跃 IP");
      else activityCell(tr,stamp(c.started),c.active && !stale ? "持续中" : "至 " + stamp(c.seen),true);
      activityCell(tr,c.seen === c.started ? "单次采样" : spanTime(c.seen - c.started));
    }
  }
  if (!body.children.length) appendEmptyRow(body,5,mode === "live" ? "本次未观测到连接" : "暂无记录");
}

function initMonitor() {
  byId("usage-close").addEventListener("click",()=>byId("usage-dialog").close());
  byId("usage-user").addEventListener("change", renderMonitor);
  const buttons = document.querySelectorAll("#usage-group button");
  buttons.forEach(b=>b.addEventListener("click",()=>{
    usageGroup = b.dataset.group;
    buttons.forEach(btn=>{
      btn.classList.toggle("active",btn===b);
      btn.setAttribute("aria-pressed",String(btn===b));
    });
    renderMonitor();
  }));
  const ranges = document.querySelectorAll("#source-range button");
  ranges.forEach(button => button.addEventListener("click", () => {
    sourceDays = Number(button.dataset.days);
    sourceLimit = sourcePage;
    ranges.forEach(b => {
      b.classList.toggle("active", b === button);
      b.setAttribute("aria-pressed", String(b === button));
    });
    if (monitorData) renderFetches(monitorData);
  }));
  byId("more-sources").addEventListener("click", () => {
    sourceLimit += sourcePage;
    renderFetches(monitorData);
  });
  byId("clear-source").addEventListener("click", () => {
    byId("monitor-device").value = "";
    selectSource(0);
    renderMonitor();
  });
  byId("monitor-device").addEventListener("change", () => {
    sourceDevice = 0;
    sourceLimit = sourcePage;
    renderMonitor();
    if (monitorData) renderFetches(monitorData);
  });
  document.querySelectorAll("#monitor-tabs button").forEach(b => b.addEventListener("click", () => {
    monitorMode = b.dataset.mode;
    renderMonitor();
    if (monitorData && monitorMode === "overview") renderFetches(monitorData);
  }));
  let loading = false;
  setInterval(async () => {
    if (loading || document.hidden || byId("app-view").classList.contains("hidden") ||
        !byId("view-online").classList.contains("active")) return;
    loading = true;
    try { await refreshIP(); }
    catch {
      monitorRefreshFailed = true;
      if (monitorData) renderMonitor();
    } finally { loading = false; }
  },15000);
}

let usageGroup = "device";
let usagePanel;

function usageRows(users, devices, rates) {
  const groups = new Map(users.map(u => [u.user_id, {...u, count: 0}]));
  for (const device of devices) {
    if (device.deleted) continue;
    const group = groups.get(device.user_id);
    if (!group) continue;
    group.count++;
    const pair = rates?.[device.id];
    if (!pair) continue;
    group.rate ||= [0,0];
    group.rate[0] += pair[0];
    group.rate[1] += pair[1];
  }
  return [...groups.values()];
}

// Reuse the overview controls and chart with independent range and request state.
function buildUsagePanel() {
  const root = byId("usage-panel");
  const copy = node => {
    const clone = node.cloneNode(true);
    for (const el of [clone,...clone.querySelectorAll("[id]")]) {
      if (el.id) el.id = "usage-" + el.id;
    }
    return clone;
  };
  byId("usage-controls").prepend(copy(byId("range-seg")));
  root.append(copy(byId("custom-range")), copy(byId("range-back").closest(".period-line")),
    copy(byId("traffic-total").closest(".card")), copy(byId("area-svg").closest(".card")));
  byId("usage-custom-toggle").setAttribute("aria-controls","usage-custom-range");
  const panel = createTrafficPanel("usage-");
  const date = byId("usage-date");
  date.addEventListener("change", () => {
    if (date.value && date.validity.valid) panel.date(date.value);
  });
  return panel;
}

async function showUsage(row, grouped) {
  const dialog = byId("usage-dialog");
  const panel = byId("usage-panel");
  const message = byId("usage-message");
  usagePanel ||= buildUsagePanel();
  const filter = { user_id: row.user_id };
  if (!grouped) filter.device_id = row.id;
  usagePanel.reset(filter);
  byId("usage-title").textContent = (grouped ? row.user : row.user + " / " + row.label) + " · 流量明细";
  panel.classList.add("hidden");
  message.textContent = "正在加载…";
  dialog.showModal();
  dialog.scrollTop = 0;
  try {
    await usagePanel.load({days:7});
    message.textContent = "";
    panel.classList.remove("hidden");
  } catch (err) {
    message.textContent = err.message;
  }
}
