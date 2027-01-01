/* ERTech AegisShield — Real-Time SOC & MDM Dashboard Controller (XSS-Safe) */
'use strict';

let currentUser = null;
let currentView = 'overview';
let ws = null;
let activeDrawerEpId = null;
const activitiesMap = new Map();
let activityPollTimer = null;
let activityTickTimer = null;
const apiCache = new Map(); // 8s stale-while-revalidate GET cache for instant tab switching
const API_CACHE_TTL_MS = 8000;
let forceFreshNext = false;

const VIEW_TITLES = {
  overview: 'Security Fabric Overview',
  endpoints: 'Endpoints & MDM Fleet Control',
  software: 'Apps, Software Deployment & Intune Compliance',
  threats: 'Malware Scanner, Threats & Quarantine Vault',
  ransomware: 'AegisRansomShield — 7-Layer Anti-Ransomware Defense',
  webshield: 'AegisWebShield — Malicious Website Blocking & Multi-DNS Sync',
  ids: 'Network IDS, Suricata EVE & Automated Playbooks',
  vlans: 'Cross-VLAN Network & Exposure Scanner',
  relays: 'Private Network Relay Sensors (NAT-Traversing)',
  secagents: 'SECOPS & SECADMIN Autonomous AI Agents (100% Fabric & Rollback)',
  ai_teams: 'Autonomous AI Hardening, QA, Patching & CVE Scraper Teams',
  remediations: 'Remediation Agent (FixForge) & OS Script Repository',
  policies: 'Security Policies & Hardening Profiles',
  installers: 'One-Click Installers & Enrollment Tokens',
  logs: 'Live Unified System & Event Logs',
  audit: 'Immutable Audit Trail & SIEM Export',
  settings: 'Organization & Security Settings',
};

function esc(val) {
  return String(val ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function fmtDate(iso) {
  if (!iso) return '—';
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? String(iso) : d.toLocaleString();
}

function fmtAgo(sec) {
  if (sec === null || sec === undefined || Number.isNaN(Number(sec))) return 'unknown';
  const s = Math.max(0, Math.round(Number(sec)));
  if (s < 60) return `${s}s ago`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m ${s % 60}s ago`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h ${m % 60}m ago`;
  const d = Math.floor(h / 24);
  return `${d}d ${h % 24}h ago`;
}

function invalidatePrefix(...prefixes) {
  for (const k of Array.from(apiCache.keys())) {
    if (prefixes.some(p => k.startsWith(p))) apiCache.delete(k);
  }
}

function showToast(msg, isError = false) {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.className = 'toast show' + (isError ? ' error' : '');
  clearTimeout(window.__toastTimer);
  window.__toastTimer = setTimeout(() => { el.className = 'toast'; }, 3500);
}

async function api(path, opts = {}) {
  const method = (opts.method || 'GET').toUpperCase();
  const headers = Object.assign({ 'Content-Type': 'application/json' }, opts.headers || {});
  if (method === 'GET' && !forceFreshNext) {
    const hit = apiCache.get(path);
    if (hit && Date.now() - hit.ts < API_CACHE_TTL_MS) {
      return hit.data;
    }
  }
  const res = await fetch(path, Object.assign({ credentials: 'same-origin' }, opts, { headers }));
  if (res.status === 401 && !path.startsWith('/api/auth/login')) {
    showAuthGate();
    throw new Error('Authentication required');
  }
  const text = await res.text();
  let data = {};
  try { data = text ? JSON.parse(text) : {}; } catch { data = { raw: text }; }
  if (!res.ok) throw new Error(data.detail || data.error || `HTTP ${res.status}`);
  if (method === 'GET') {
    apiCache.set(path, { ts: Date.now(), data });
  } else {
    apiCache.clear(); // any mutation immediately invalidates read cache
  }
  return data;
}

function showAuthGate() {
  document.getElementById('auth-overlay').style.display = 'flex';
}
function hideAuthGate() {
  document.getElementById('auth-overlay').style.display = 'none';
}

function switchView(view) {
  currentView = view;
  document.querySelectorAll('.nav-item').forEach(btn => {
    btn.classList.toggle('active', btn.dataset.view === view);
  });
  document.querySelectorAll('.view-section').forEach(sec => {
    sec.classList.toggle('active', sec.id === `view-${view}`);
  });
  document.getElementById('page-title').textContent = VIEW_TITLES[view] || view;
  if (window.onByteViewChange) window.onByteViewChange(view);
  loadCurrentView();
}

async function loadCurrentView() {
  try {
    if (currentView === 'overview') await loadOverview();
    else if (currentView === 'endpoints') await loadEndpoints();
    else if (currentView === 'software') await loadSoftwareIntune();
    else if (currentView === 'threats') await loadThreatsAndQuarantine();
    else if (currentView === 'ransomware') await loadRansomware();
    else if (currentView === 'webshield') await loadWebShield();
    else if (currentView === 'ids') await loadIDS();
    else if (currentView === 'vlans') await loadVlansAndHosts();
    else if (currentView === 'relays') await loadRelays();
    else if (currentView === 'secagents') await loadSecAgents();
    else if (currentView === 'ai_teams') await loadAITeams();
    else if (currentView === 'remediations') await loadRemediations();
    else if (currentView === 'policies') await loadPolicies();
    else if (currentView === 'installers') await loadTokens();
    else if (currentView === 'logs') await loadSystemLogs();
    else if (currentView === 'audit') await loadAudit();
    else if (currentView === 'settings') await loadSettings();
  } catch (err) {
    if (err.message !== 'Authentication required') showToast(err.message, true);
  }
}

async function withButtonBusy(btn, busyLabel, fn) {
  if (!btn) return fn();
  const prevHtml = btn.innerHTML;
  btn.disabled = true;
  btn.innerHTML = `<span class="spinner"></span> ${esc(busyLabel)}`;
  try {
    return await fn();
  } finally {
    btn.disabled = false;
    btn.innerHTML = prevHtml;
  }
}

function fmtElapsed(sec) {
  const s = Math.max(0, Math.round(Number(sec) || 0));
  const m = Math.floor(s / 60);
  const r = s % 60;
  return m > 0 ? `${m}m ${String(r).padStart(2, '0')}s` : `${r}s`;
}

function setWorkDockOpen(open) {
  const dock = document.getElementById('work-dock');
  const chev = document.getElementById('work-dock-chevron');
  if (!dock) return;
  dock.classList.toggle('collapsed', !open);
  if (chev) chev.textContent = open ? '▼' : '▲';
}

function upsertActivity(act, autoOpen = true) {
  if (!act || !act.id) return;
  const prev = activitiesMap.get(act.id);
  const isNewRunning = act.status === 'running' && (!prev || prev.status !== 'running');
  activitiesMap.set(act.id, act);
  renderActivities();
  if (isNewRunning && autoOpen) setWorkDockOpen(true);
  ensureActivityPolling();
}

async function fetchActivities() {
  try {
    const res = await api('/api/activities');
    (res.activities || []).forEach(a => activitiesMap.set(a.id, a));
    renderActivities();
    ensureActivityPolling();
  } catch {}
  loadOverviewRecommendations();
}

async function loadOverviewRecommendations() {
  const el = document.getElementById('overview-recs');
  if (!el) return;
  try {
    const res = await api('/api/recommendations?status=open');
    const items = (res.recommendations || []).slice(0, 6);
    if (!items.length) {
      el.innerHTML = '<div class="feed-item"><span style="color:var(--accent-text);">All clear — no open recommendations right now. Click Run Agent to re-audit.</span><span class="badge badge-ok">clean</span></div>';
      return;
    }
    el.innerHTML = items.map(r => `
      <div class="feed-item" style="gap:10px;">
        <span style="flex:1;">
          <span class="badge badge-${esc(r.severity)}">${esc(r.severity)}</span>
          <strong style="margin-left:6px;">${esc(r.title)}</strong>
          <div style="font-size:0.74rem; color:var(--muted); margin-top:2px;">${esc(r.hostname || 'fleet')} · ${esc(r.target_os)} · ${esc(r.category)}</div>
        </span>
        <div style="display:flex; gap:6px;">
          ${r.endpoint_id ? `<button class="btn btn-sm btn-primary" onclick="fixRecommendation('${esc(r.id)}')">Fix Now</button>` : ''}
        </div>
      </div>
    `).join('');
  } catch {}
}

function ensureActivityPolling() {
  const hasRunning = Array.from(activitiesMap.values()).some(a => a.status === 'running');
  if (hasRunning && !activityPollTimer) {
    activityPollTimer = setInterval(fetchActivities, 1500);
  } else if (!hasRunning && activityPollTimer) {
    clearInterval(activityPollTimer);
    activityPollTimer = null;
  }
  if (hasRunning && !activityTickTimer) {
    activityTickTimer = setInterval(renderActivities, 1000);
  } else if (!hasRunning && activityTickTimer) {
    clearInterval(activityTickTimer);
    activityTickTimer = null;
  }
}

function renderActivities() {
  const list = Array.from(activitiesMap.values())
    .sort((a, b) => String(b.started_at || '').localeCompare(String(a.started_at || '')))
    .slice(0, 18);
  const running = list.filter(a => a.status === 'running');
  const pill = document.getElementById('activity-pill');
  const pillText = document.getElementById('activity-pill-text');
  const badge = document.getElementById('work-dock-count');
  const spin = document.getElementById('work-dock-spinner');
  const body = document.getElementById('work-dock-body');

  if (pill && pillText) {
    pill.classList.toggle('active', running.length > 0);
    if (running.length > 0) {
      const top = running[0];
      pillText.textContent = `${running.length} running · ${top.percent}%`;
    } else {
      pillText.textContent = list.length ? `Activity (${list.length})` : 'Activity Log';
    }
  }
  if (badge) {
    badge.className = `badge badge-${running.length ? 'ok' : 'muted'}`;
    badge.textContent = running.length ? `${running.length} active` : `${list.length} logged`;
  }
  if (spin) spin.style.display = running.length ? 'inline-block' : 'none';
  if (!body) return;

  if (!list.length) {
    body.innerHTML = '<div style="color:var(--muted); font-size:0.8rem; text-align:center; padding:12px;">No background activity yet. Start any VLAN scan, file scan, AI audit, QA run, or CVE scrape to watch live progress and step-by-step work here.</div>';
    return;
  }

  body.innerHTML = list.map(a => {
    const elapsed = a.status === 'running' && a.started_at
      ? Math.max(a.elapsed_sec || 0, (Date.now() - Date.parse(a.started_at)) / 1000)
      : (a.elapsed_sec || 0);
    const logs = (a.logs || []).slice(-10);
    const logHtml = logs.map(l => `<div><span class="log-ts">[${esc(l.ts)}]</span><span class="log-${esc(l.level || 'info')}">${esc(l.msg)}</span></div>`).join('');
    return `
      <div class="work-card ${esc(a.status)}">
        <div class="work-card-top">
          <span>${a.status === 'running' ? '<span class="spinner"></span> ' : ''}<strong>${esc(a.title)}</strong></span>
          <span style="display:flex; gap:6px; align-items:center;">
            <span class="mono" style="font-size:0.72rem; color:var(--dim);">${esc(fmtElapsed(elapsed))}</span>
            <span class="badge badge-${a.status === 'completed' ? 'ok' : (a.status === 'failed' ? 'critical' : 'info')}">${esc(a.status)} ${esc(a.percent)}%</span>
          </span>
        </div>
        <div class="progress-bar" style="height:7px;">
          <div class="progress-fill ${a.status === 'running' ? 'active' : ''}" style="width:${esc(a.percent)}%; ${a.status === 'failed' ? 'background:#ef4444;' : ''}"></div>
        </div>
        <div class="work-card-step">${esc(a.current_step)}</div>
        ${logHtml ? `<div class="work-log">${logHtml}</div>` : ''}
      </div>
    `;
  }).join('');

  // Mirror latest VLAN scan logs inline in Cross-VLAN Scanner tab
  const vlanLogEl = document.getElementById('vlan-live-log');
  const latestVlan = list.find(a => a.kind === 'vlan_scan' || a.kind === 'relay_scan');
  if (vlanLogEl && latestVlan) {
    document.getElementById('vlan-scan-progress-wrap').style.display = 'block';
    document.getElementById('vlan-scan-label').textContent = latestVlan.current_step;
    document.getElementById('vlan-scan-pct').textContent = `${latestVlan.percent}%`;
    const fill = document.getElementById('vlan-scan-fill');
    fill.style.width = `${latestVlan.percent}%`;
    fill.classList.toggle('active', latestVlan.status === 'running');
    vlanLogEl.innerHTML = (latestVlan.logs || []).slice(-15).map(l => `<div><span class="log-ts">[${esc(l.ts)}]</span><span class="log-${esc(l.level || 'info')}">${esc(l.msg)}</span></div>`).join('');
    vlanLogEl.scrollTop = vlanLogEl.scrollHeight;
  }

  // Mirror latest AI Team work logs inline in AI Teams tab
  const aiPanel = document.getElementById('ai-live-panel');
  const aiLogEl = document.getElementById('ai-live-log');
  const latestAi = list.find(a => a.kind === 'ai_audit' || a.kind === 'ai_qa' || a.kind === 'ai_intel' || a.kind === 'patch');
  if (aiPanel && aiLogEl && latestAi) {
    aiPanel.style.display = 'block';
    aiLogEl.innerHTML = (latestAi.logs || []).slice(-20).map(l => `<div><span class="log-ts">[${esc(l.ts)}]</span><span class="log-${esc(l.level || 'info')}">${esc(l.msg)}</span></div>`).join('');
    aiLogEl.scrollTop = aiLogEl.scrollHeight;
  }
}

/* ---------- WebSocket ---------- */
function connectWS() {
  if (ws) { try { ws.close(); } catch {} }
  const proto = location.protocol === 'https:' ? 'wss' : 'ws';
  ws = new WebSocket(`${proto}://${location.host}/ws`);
  const dot = document.getElementById('ws-dot');
  const label = document.getElementById('ws-label');
  ws.onopen = () => { dot.classList.add('connected'); label.textContent = 'Live SOC'; };
  ws.onclose = () => {
    dot.classList.remove('connected');
    label.textContent = 'Reconnecting';
    setTimeout(() => { if (currentUser) connectWS(); }, 4000);
  };
  ws.onmessage = (evt) => {
    try {
      const msg = JSON.parse(evt.data);
      if (msg.type === 'connected' || msg.type === 'pong') return;
      if (msg.type === 'system_log') {
        if (currentView === 'logs' && document.getElementById('logs-live-toggle')?.checked) {
          prependSystemLogLine(msg.data);
        }
        return;
      }
      if (msg.type === 'secagents_updated') {
        invalidatePrefix('/api/secagents', '/api/overview', '/api/analytics');
        if (currentView === 'secagents') loadSecAgents();
        if (currentView === 'overview') loadOverview();
      }
      if (msg.type === 'remediation_updated') {
        invalidatePrefix('/api/recommendations', '/api/remediations');
        if (currentView === 'remediations') loadRemediations();
        if (currentView === 'overview') loadOverviewRecommendations();
      }
      if (msg.type === 'software_deployment_updated') {
        invalidatePrefix('/api/intune');
        if (currentView === 'software') loadSoftwareIntune();
      }
      if (msg.type === 'activity_update') {
        upsertActivity(msg.data, true);
        return;
      }
      pushLiveEvent(msg.type, msg.data || {});
      if (msg.type === 'vlan_scan_progress') {
        const w = document.getElementById('vlan-scan-progress-wrap');
        w.style.display = 'block';
        document.getElementById('vlan-scan-label').textContent = `Scanning ${msg.data.current_vlan} — ${msg.data.hosts_found} hosts`;
        document.getElementById('vlan-scan-pct').textContent = `${msg.data.percent}%`;
        document.getElementById('vlan-scan-fill').style.width = `${msg.data.percent}%`;
      } else if (msg.type === 'vlan_scan_completed') {
        document.getElementById('vlan-scan-label').textContent = `Completed — ${msg.data.hosts_found} hosts, ${msg.data.open_ports_found} open ports, ${msg.data.risks_found} risks`;
        document.getElementById('vlan-scan-pct').textContent = '100%';
        document.getElementById('vlan-scan-fill').style.width = '100%';
        if (currentView === 'vlans') loadVlansAndHosts();
      } else if (msg.type === 'command_result' || msg.type === 'mdm_command' || msg.type === 'endpoint_heartbeat') {
        invalidatePrefix('/api/endpoints', '/api/overview', '/api/analytics');
        const evEpId = msg.data && (msg.data.endpoint_id || msg.data.id);
        if (activeDrawerEpId && evEpId === activeDrawerEpId) {
          openEndpointDrawer(activeDrawerEpId, true);
        }
        if (currentView === 'endpoints') loadEndpoints();
        if (currentView === 'overview') loadOverview();
        if (msg.type === 'command_result') {
          fetchActivities();
          if (msg.data && msg.data.action && msg.data.action !== 'clear_pending') {
            const sum = (msg.data.result && msg.data.result.summary) || `${msg.data.action} ${msg.data.status}`;
            showToast(sum, msg.data.status === 'failed');
          }
        }
      } else if (msg.type === 'endpoint_removed') {
        apiCache.clear();
        if (activeDrawerEpId && msg.data && msg.data.id === activeDrawerEpId) {
          document.getElementById('ep-drawer-backdrop').classList.remove('open');
          activeDrawerEpId = null;
        }
        if (currentView === 'endpoints') loadEndpoints();
        if (currentView === 'overview') loadOverview();
      } else if (currentView === 'overview') {
        loadOverview();
      }
    } catch {}
  };
}

function pushLiveEvent(type, data) {
  const feed = document.getElementById('live-stream');
  if (!feed) return;
  const item = document.createElement('div');
  item.className = 'feed-item';
  const summary = data.title || data.message || data.hostname || data.action || data.current_vlan || JSON.stringify(data).slice(0, 80);
  item.innerHTML = `<span><strong class="mono">${esc(type)}</strong> — ${esc(summary)}</span><span class="badge badge-${esc(data.severity || 'info')}">${esc(data.severity || 'live')}</span>`;
  feed.prepend(item);
  while (feed.children.length > 25) feed.lastElementChild.remove();
}

/* ---------- 1. Overview (v3.9 Executive SOC + Live Charts) ---------- */
const KPI_ICONS = {
  endpoints: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="3" width="20" height="14" rx="2"/><path d="M8 21h8M12 17v4"/></svg>',
  threats: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="M12 8v4M12 16h.01"/></svg>',
  ids: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M22 12h-4l-3 9L9 3l-3 9H2"/></svg>',
  quarantine: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>',
  blocked: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="m4.9 4.9 14.2 14.2"/></svg>',
  vlans: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M2 12h20M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10"/></svg>',
};

async function loadOverview() {
  const [data, charts] = await Promise.all([
    api('/api/overview'),
    api('/api/analytics/charts').catch(() => null),
  ]);
  const score = data.fabric_score ?? 0;
  document.getElementById('fabric-score-text').textContent = score;
  const circ = 351.85;
  const ring = document.getElementById('fabric-ring');
  ring.setAttribute('stroke-dashoffset', String(circ * (1 - score / 100)));
  ring.setAttribute('stroke', score >= 80 ? '#22c55e' : (score >= 55 ? '#f59e0b' : '#ef4444'));

  const posturePill = document.getElementById('topbar-posture-pill');
  if (posturePill) {
    posturePill.className = 'topbar-posture-pill' + (score >= 80 ? '' : (score >= 55 ? ' warn' : ' danger'));
    posturePill.textContent = score >= 80 ? `Protected · ${score}%` : (score >= 55 ? `Review · ${score}%` : `At Risk · ${score}%`);
  }

  const eng = data.engines || {};
  document.getElementById('engine-badges').innerHTML = `
    <span class="badge badge-ok">Signatures v${esc(eng.signature_version)} (${esc(eng.signature_count)} rules)</span>
    <span class="badge ${eng.clamav?.active ? 'badge-ok' : 'badge-muted'}">ClamAV: ${eng.clamav?.active ? 'Active' : 'Sidecar Ready'}</span>
    <span class="badge ${eng.suricata_eve_configured ? 'badge-ok' : 'badge-info'}">Suricata EVE: ${eng.suricata_eve_configured ? 'Tailing' : 'API Ready'}</span>
    <span class="badge badge-ok">Zero-Popup Agent</span>
  `;
  loadHardeningStrip();

  const k = data.kpis;
  const sp = (charts && charts.timeline_24h && charts.timeline_24h.kpi_sparklines) || {};
  const isLight = document.documentElement.dataset.theme === 'light';
  const cOk = isLight ? '#16a34a' : '#22c55e';
  const cCyan = isLight ? '#0284c7' : '#38bdf8';
  const cWarn = isLight ? '#d97706' : '#f59e0b';
  const cRed = isLight ? '#dc2626' : '#ef4444';
  const cViolet = isLight ? '#7c3aed' : '#a78bfa';

  const cards = [
    ['Endpoints Online', `${k.online_endpoints} / ${k.total_endpoints}`, `${k.isolated_endpoints} isolated`, '', 'ok', KPI_ICONS.endpoints, sp.endpoints, cOk],
    ['Active Threats', k.active_threats, `${k.critical_threats} critical`, k.active_threats ? 'var(--danger-text)' : 'var(--accent-text)', k.active_threats ? 'danger' : 'ok', KPI_ICONS.threats, sp.threats, k.active_threats ? cRed : cOk],
    ['Unack IDS Alerts', k.ids_alerts, 'Built-in + Suricata', k.ids_alerts ? 'var(--warn-text)' : 'var(--accent-text)', k.ids_alerts ? 'warn' : 'ok', KPI_ICONS.ids, sp.ids, k.ids_alerts ? cWarn : cOk],
    ['Quarantine Vault', k.quarantine_count, 'AES-256-GCM vault', '', 'info', KPI_ICONS.quarantine, sp.quarantine, cCyan],
    ['Blocked IPs', k.blocked_ips, 'WAF + Playbooks', '', 'info', KPI_ICONS.blocked, sp.blocked_ips, cViolet],
    ['VLANs / Hosts', `${k.vlans} / ${k.discovered_hosts}`, `${k.rogue_hosts} unmanaged/rogue`, k.rogue_hosts ? 'var(--warn-text)' : '', k.rogue_hosts ? 'warn' : 'info', KPI_ICONS.vlans, sp.hosts, k.rogue_hosts ? cWarn : cCyan],
  ];
  document.getElementById('kpi-grid').innerHTML = cards.map(([lbl, val, sub, col, tone, ico, sparkArr, spCol]) => `
    <div class="glass kpi-card">
      <div class="kpi-card-top">
        <div class="kpi-label">${esc(lbl)}</div>
        <span class="kpi-icon-badge ${tone}">${ico}</span>
      </div>
      <div class="kpi-card-bottom">
        <div style="min-width:0;">
          <div class="kpi-val" style="${col ? 'color:' + col : ''}">${esc(val)}</div>
          <div class="kpi-sub">${esc(sub)}</div>
        </div>
        ${window.AegisCharts ? window.AegisCharts.sparklineSvg(sparkArr, spCol, 72, 26) : ''}
      </div>
    </div>
  `).join('');

  if (charts && window.AegisCharts) {
    window.AegisCharts.renderAreaTimeline(document.getElementById('chart-timeline'), charts.timeline_24h);
    window.AegisCharts.renderRadar7(document.getElementById('chart-radar'), charts.radar_pillars);
    window.AegisCharts.renderSeverityDonut(document.getElementById('chart-severity-donut'), charts.severity_donut);
    window.AegisCharts.renderModuleBars(document.getElementById('chart-module-bars'), charts.module_scores);
    window.AegisCharts.renderFleetCard(document.getElementById('chart-fleet-telemetry'), charts.fleet_breakdown);
    window.AegisCharts.renderVlanExposure(document.getElementById('chart-vlan-exposure'), charts.vlan_exposure);
  }

  const combined = [
    ...(data.recent_threats || []).map(t => ({ sev: t.severity, src: t.engine, msg: t.title, ts: t.detected_at })),
    ...(data.recent_ids || []).map(e => ({ sev: e.severity, src: e.source, msg: e.message, ts: e.created_at })),
  ].sort((a, b) => String(b.ts).localeCompare(String(a.ts))).slice(0, 10);

  document.getElementById('overview-alerts').innerHTML = combined.length
    ? combined.map(a => `<div class="feed-item"><span><strong>${esc(a.src)}</strong>: ${esc(a.msg)}</span><span class="badge badge-${esc(a.sev)}">${esc(a.sev)}</span></div>`).join('')
    : `<div class="feed-item"><span style="color:var(--muted);">No active threats or alerts — all clear.</span><span class="badge badge-ok">clean</span></div>`;

  // Onboarding banner for new SaaS tenants
  try {
    const usage = await api('/api/org/usage');
    const ob = usage.onboarding || {};
    const banner = document.getElementById('onboarding-banner');
    if (banner && (!ob.has_endpoint_or_relay || !ob.has_scan)) {
      banner.style.display = 'block';
      document.getElementById('onboarding-steps').innerHTML = `
        <span class="badge ${ob.has_token ? 'badge-ok' : 'badge-warn'}">${ob.has_token ? '✓' : '1.'} Create Enrollment Token</span>
        <button class="btn btn-sm" onclick="switchView('installers')">Tokens &amp; Agents</button>
        <span class="badge ${ob.has_endpoint_or_relay ? 'badge-ok' : 'badge-warn'}">${ob.has_endpoint_or_relay ? '✓' : '2.'} Enroll Agent or LAN Relay</span>
        <button class="btn btn-sm" onclick="switchView('relays')">Deploy Relay</button>
        <span class="badge ${ob.has_scan ? 'badge-ok' : 'badge-warn'}">${ob.has_scan ? '✓' : '3.'} Run Cross-VLAN Scan</span>
        <button class="btn btn-sm" onclick="switchView('vlans')">Scan VLANs</button>
      `;
    } else if (banner) {
      banner.style.display = 'none';
    }
  } catch {}
  loadOverviewRecommendations();
}

/* ---------- 2. Endpoints & MDM ---------- */
let addHostToken = '';
let addHostOS = 'windows';

function buildOsSnippet(osKey, origin, token) {
  const tok = token || 'YOUR_TOKEN';
  const map = {
    windows: {
      label: 'Windows 10/11/Server (.exe Setup / .msi Enterprise / Zero-Popup PS1)',
      cmd: `# Silent Setup.exe (MDM/Intune):\nERTechAegisShieldSetup.exe /S /SERVER=${origin} /TOKEN=${tok}\n# Or Enterprise MSI (GPO):\nmsiexec /i ERTechAegisShield.msi /qn SERVERURL=${origin} ENROLLTOKEN=${tok}\n# Or PowerShell 1-liner:\nirm "${origin}/api/installers/windows.ps1?token=${tok}" | iex`,
      dl: `${origin}/api/installers/windows-setup.exe`,
      dlText: 'Download Setup .exe',
      dl2: `${origin}/api/installers/windows.msi`,
      dl2Text: 'Download Enterprise .msi',
      uninstall: `ERTechAegisShieldSetup.exe /UNINSTALL   # or: irm "${origin}/api/installers/uninstall-windows.ps1" | iex`,
    },
    macos: {
      label: 'macOS (Apple Silicon & Intel — .pkg / launchd)',
      cmd: `# Native .pkg install:\nsudo AEGIS_SERVER="${origin}" AEGIS_TOKEN="${tok}" installer -pkg ERTechAegisShield-Agent.pkg -target /\n# Or 1-liner:\ncurl -fsSL "${origin}/api/installers/macos.sh?token=${tok}" | bash`,
      dl: `${origin}/api/installers/macos.pkg`,
      dlText: 'Download macOS .pkg',
      dl2: `${origin}/api/installers/macos.sh?token=${tok}`,
      dl2Text: 'Download macos.sh',
      uninstall: `curl -fsSL "${origin}/api/installers/uninstall-macos.sh" | bash`,
    },
    linux: {
      label: 'Linux (.deb Debian/Ubuntu · .rpm RHEL/Fedora · systemd)',
      cmd: `# Debian / Ubuntu (.deb):\nsudo AEGIS_SERVER="${origin}" AEGIS_TOKEN="${tok}" apt install ./ertech-aegisshield-agent.deb\n# RHEL / Fedora / Rocky (.rpm):\nsudo AEGIS_SERVER="${origin}" AEGIS_TOKEN="${tok}" dnf install ./ertech-aegisshield-agent.rpm\n# Or universal script:\ncurl -fsSL "${origin}/api/installers/linux.sh?token=${tok}" | bash`,
      dl: `${origin}/api/installers/aegisshield-agent.deb`,
      dlText: 'Download Debian .deb',
      dl2: `${origin}/api/installers/linux.rpm`,
      dl2Text: 'Download RHEL .rpm',
      uninstall: `sudo apt purge ertech-aegisshield-agent   # or: curl -fsSL "${origin}/api/installers/uninstall-linux.sh" | sudo bash`,
    },
    freebsd: {
      label: 'FreeBSD / OPNsense / pfSense',
      cmd: `fetch -o - "${origin}/api/installers/freebsd.sh?token=${tok}" | sh`,
      dl: `${origin}/api/installers/freebsd.sh?token=${tok}`,
      dlText: 'Download freebsd.sh',
      uninstall: `service aegisshield stop && rm -rf /usr/local/ertech-aegisshield /usr/local/etc/rc.d/aegisshield`,
    },
    docker: {
      label: 'Docker Container Agent',
      cmd: `curl -fsSL "${origin}/api/installers/docker-agent.sh?token=${tok}" | bash`,
      dl: `${origin}/api/installers/docker-agent.sh?token=${tok}`,
      dlText: 'Download docker-agent.sh',
      uninstall: `docker rm -f ertech-aegis-agent && docker volume rm aegis_agent_data`,
    },
    k8s: {
      label: 'Kubernetes / K3s DaemonSet',
      cmd: `kubectl apply -f "${origin}/api/installers/k8s-daemonset.yaml?token=${tok}"`,
      dl: `${origin}/api/installers/k8s-daemonset.yaml?token=${tok}`,
      dlText: 'Download k8s-daemonset.yaml',
      uninstall: `kubectl delete daemonset ertech-aegisshield-agent -n kube-system`,
    },
    android: {
      label: 'Android (Termux ARM64)',
      cmd: `curl -fsSL "${origin}/api/installers/android.sh?token=${tok}" | sh`,
      dl: `${origin}/api/installers/android.sh?token=${tok}`,
      dlText: 'Download android.sh',
      uninstall: `pkill -f aegis_agent.py; rm -rf ~/ertech-aegisshield`,
    },
    ios: {
      label: 'iOS / iPadOS MDM Profile (.mobileconfig)',
      cmd: `${origin}/api/installers/apple.mobileconfig?token=${tok}`,
      dl: `${origin}/api/installers/apple.mobileconfig?token=${tok}`,
      dlText: 'Download apple.mobileconfig',
      uninstall: `Settings → General → VPN & Device Management → ERTech AegisShield → Remove Profile`,
    },
  };
  return map[osKey] || map.windows;
}

window.copyCodeText = async function (elId, btn) {
  const el = document.getElementById(elId);
  if (!el) return;
  try {
    await navigator.clipboard.writeText(el.textContent);
    if (btn) {
      const prev = btn.textContent;
      btn.textContent = 'Copied!';
      setTimeout(() => { btn.textContent = prev; }, 1200);
    }
    showToast('Copied to clipboard');
  } catch {
    showToast('Select text and press Ctrl+C', true);
  }
};

window.selectAddHostOS = function (osKey) {
  addHostOS = osKey;
  document.querySelectorAll('#ah-os-tabs .os-tab').forEach(b => b.classList.toggle('active', b.dataset.os === osKey));
  const info = buildOsSnippet(osKey, window.location.origin, addHostToken);
  document.getElementById('ah-install-label').textContent = info.label;
  document.getElementById('ah-install-cmd').textContent = info.cmd;
  const dl = document.getElementById('ah-dl-script');
  dl.href = info.dl;
  dl.textContent = info.dlText;
  const dl2 = document.getElementById('ah-dl-secondary');
  if (dl2) {
    if (info.dl2) {
      dl2.href = info.dl2;
      dl2.textContent = info.dl2Text;
      dl2.style.display = 'inline-flex';
    } else {
      dl2.style.display = 'none';
    }
  }
  document.getElementById('ah-uninstall-cmd').textContent = info.uninstall;
};

window.generateAddHostToken = async function () {
  const statusEl = document.getElementById('ah-token-status');
  const label = (document.getElementById('ah-label')?.value || '').trim() || 'Quick Add Host';
  if (statusEl) statusEl.textContent = 'Generating short-lived token...';
  try {
    const res = await api('/api/enrollment-tokens', {
      method: 'POST',
      body: JSON.stringify({ label, max_uses: 5, ttl_hours: 24 }),
    });
    addHostToken = res.token;
    if (statusEl) statusEl.textContent = `Active token ready (${label} · expires in 24h · max 5 uses)`;
    selectAddHostOS(addHostOS);
  } catch (err) {
    if (statusEl) statusEl.textContent = `Could not generate token: ${err.message}`;
    selectAddHostOS(addHostOS);
  }
};

window.closeHelpMenu = function () {
  const helpBtn = document.getElementById('btn-help-menu');
  const helpMenu = document.getElementById('help-dropdown');
  if (helpMenu) helpMenu.classList.remove('open');
  if (helpBtn) helpBtn.setAttribute('aria-expanded', 'false');
};

window.openAboutModal = function () {
  window.closeHelpMenu();
  const modal = document.getElementById('about-modal');
  if (modal) modal.style.display = 'flex';
};

window.closeAboutModal = function () {
  const modal = document.getElementById('about-modal');
  if (modal) modal.style.display = 'none';
};

window.openAddHostModal = async function () {
  const modal = document.getElementById('add-host-modal');
  if (!modal) return;
  modal.style.display = 'flex';
  selectAddHostOS(addHostOS);
  if (!addHostToken) await generateAddHostToken();
};

window.closeAddHostModal = function () {
  const modal = document.getElementById('add-host-modal');
  if (modal) modal.style.display = 'none';
};

window.removeEndpoint = async function (epId, hostname, mode = 'remove') {
  const msg = mode === 'uninstall'
    ? `Send remote self_uninstall to "${hostname}"?\n\nThe agent will remove its scheduled task/service, lift any isolation firewall rules, delete local config, and auto-remove itself from your MDM fleet.`
    : `Force remove "${hostname}" from the MDM fleet?\n\nHistorical alerts and quarantine records are preserved (detached). Run the clean uninstaller on the host if the agent is still installed.`;
  if (!confirm(msg)) return;
  try {
    const res = await api(`/api/endpoints/${encodeURIComponent(epId)}?mode=${encodeURIComponent(mode)}`, { method: 'DELETE' });
    if (mode === 'uninstall') {
      showToast(`Queued remote uninstall on ${hostname} (status: uninstalling)`);
      if (activeDrawerEpId === epId) await openEndpointDrawer(epId);
    } else {
      showToast(`Removed ${hostname} from MDM fleet`);
      if (activeDrawerEpId === epId) {
        document.getElementById('ep-drawer-backdrop').classList.remove('open');
        activeDrawerEpId = null;
      }
    }
    loadEndpoints();
    fetchActivities();
    return res;
  } catch (err) {
    showToast(err.message, true);
  }
};

async function loadEndpoints() {
  const { endpoints } = await api('/api/endpoints');
  const tbody = document.getElementById('endpoints-tbody');
  if (!endpoints.length) {
    tbody.innerHTML = `<tr><td colspan="8" style="color:var(--muted); text-align:center; padding:26px;">
      <div style="margin-bottom:10px;">No endpoints enrolled yet.</div>
      <button class="btn btn-primary btn-sm" onclick="openAddHostModal()">+ Add Your First Host / Workstation</button>
    </td></tr>`;
    return;
  }
  tbody.innerHTML = endpoints.map(ep => {
    const def = ep.defender_status || {};
    const fw = ep.firewall_status || {};
    const defBadge = def.realtime ? '<span class="badge badge-ok">AV ON</span>' : (def.supported ? '<span class="badge badge-warn">Check</span>' : '<span class="badge badge-muted">N/A</span>');
    const fwBadge = fw.isolated ? '<span class="badge badge-critical">ISOLATED</span>' : (fw.active || (fw.profiles || []).some(p => p.Enabled) ? '<span class="badge badge-ok">FW ON</span>' : '<span class="badge badge-muted">FW</span>');
    return `<tr>
      <td><strong>${esc(ep.hostname)}</strong><div class="mono" style="font-size:0.7rem;color:var(--dim);">${esc(ep.id)} · v${esc(ep.agent_version || '—')}</div></td>
      <td>${esc(ep.os_version || ep.os_type)}</td>
      <td class="mono">${esc(ep.ip_address)}${ep.vlan_id ? ` <span class="badge badge-info">V${esc(ep.vlan_id)}</span>` : ''}</td>
      <td><strong>${esc(ep.posture_score)}</strong>/100</td>
      <td>${defBadge} ${fwBadge}</td>
      <td><span class="badge badge-${esc(ep.status)}">${esc(ep.status)}</span></td>
      <td style="font-size:0.78rem;color:var(--muted);">${esc(fmtDate(ep.last_seen))}<div class="mono" style="font-size:0.68rem;color:${ep.is_online ? '#86efac' : '#fcd34d'};">${esc(fmtAgo(ep.last_seen_ago_sec))}</div></td>
      <td style="display:flex; gap:6px; flex-wrap:wrap;">
        <button class="btn btn-sm btn-primary" onclick="openEndpointDrawer('${esc(ep.id)}')">Manage</button>
        <button class="btn btn-sm btn-danger" onclick="removeEndpoint('${esc(ep.id)}','${esc(ep.hostname)}','remove')" data-tip="Remove this host from your MDM fleet immediately while keeping historical threat records.">Remove</button>
      </td>
    </tr>`;
  }).join('');
}

function summarizeCmdResult(c) {
  const r = c && c.result;
  if (!r || typeof r !== 'object') return '';
  if (r.summary) return String(r.summary);
  if (r.error) return `Error: ${r.error}`;
  const parts = [];
  if (r.files_scanned !== undefined) parts.push(`${r.files_scanned} files scanned`);
  if (r.local_hits !== undefined) parts.push(`${r.local_hits} threat(s)`);
  if (r.persistence_count !== undefined) parts.push(`${r.persistence_count} persistence items`);
  if (r.rule_count !== undefined) parts.push(`${r.rule_count} rules synced`);
  if (r.defender && r.defender.permission_limited) parts.push('Defender needs Admin elevation');
  else if (r.defender && r.defender.ok) parts.push(`Defender ${r.defender.scan_type || 'OK'}`);
  if (r.output) parts.push(String(r.output).slice(0, 120));
  return parts.join(' · ');
}

window.clearPendingCommands = async function (epId) {
  try {
    const res = await api(`/api/endpoints/${encodeURIComponent(epId)}/commands/pending`, { method: 'DELETE' });
    showToast(`Cleared ${res.cleared || 0} pending command(s)`);
    await openEndpointDrawer(epId, true);
    fetchActivities();
  } catch (err) {
    showToast(err.message, true);
  }
};

window.openEndpointDrawer = async function (epId, silent = false) {
  activeDrawerEpId = epId;
  if (silent) invalidatePrefix(`/api/endpoints/${encodeURIComponent(epId)}`);
  const data = await api(`/api/endpoints/${encodeURIComponent(epId)}`);
  const ep = data.endpoint;
  const cmds = data.commands || [];
  const pendingCount = cmds.filter(c => c.status === 'pending' || c.status === 'dispatched').length;
  document.getElementById('drawer-title').textContent = `${ep.hostname} (${ep.status})`;
  const actions = [
    ['quick_scan', 'Quick Scan', 'btn-primary'],
    ['full_scan', 'Full Scan', ''],
    ['persistence_sweep', 'Persistence Sweep', 'btn-cyan'],
    ['update_signatures', 'Update Signatures', ''],
    ['defender_update', 'Update Defender', ''],
    ['enforce_firewall', 'Enforce Firewall', ''],
    ['collect_diagnostics', 'Diagnostics', ''],
    ['sync_intune_compliance', 'Sync Compliance', 'btn-cyan'],
    ['list_installed_software', 'Installed Apps', ''],
    ['check_os_updates', 'Check OS Updates', ''],
    [ep.status === 'isolated' ? 'unisolate_host' : 'isolate_host', ep.status === 'isolated' ? 'Unisolate Host' : 'Isolate Host', ep.status === 'isolated' ? 'btn-primary' : 'btn-danger'],
  ];

  const livenessBanner = ep.is_online
    ? `<div style="padding:10px 12px; border:1px solid rgba(34,197,94,0.38); border-radius:10px; background:rgba(34,197,94,0.09); margin-bottom:14px; font-size:0.8rem; display:flex; justify-content:space-between; align-items:center; gap:8px; flex-wrap:wrap;">
        <span><strong style="color:#86efac;">● Agent Online</strong> · v${esc(ep.agent_version || '—')} · last heartbeat <strong>${esc(fmtAgo(ep.last_seen_ago_sec))}</strong> · ~4s MDM polling</span>
        ${pendingCount ? `<span class="badge badge-pending">${pendingCount} running</span>` : '<span class="badge badge-ok">Ready</span>'}
      </div>`
    : `<div style="padding:12px; border:1px solid rgba(245,158,11,0.45); border-radius:10px; background:rgba(245,158,11,0.1); margin-bottom:14px; font-size:0.8rem;">
        <div style="font-weight:700; color:#fcd34d; margin-bottom:5px;">⚠ Agent Offline — Last seen ${esc(fmtAgo(ep.last_seen_ago_sec))} (${esc(fmtDate(ep.last_seen))})</div>
        <div style="color:var(--muted); margin-bottom:9px;">Queued MDM scans and commands will stay <strong>pending</strong> until the AegisShield agent daemon starts or reconnects on this host.</div>
        <div style="display:flex; gap:8px; flex-wrap:wrap;">
          <button class="btn btn-sm btn-primary" onclick="openAddHostModal()">Re-Enroll / Install Agent</button>
          ${pendingCount ? `<button class="btn btn-sm" onclick="clearPendingCommands('${esc(ep.id)}')">Clear ${pendingCount} Pending</button>` : ''}
        </div>
      </div>`;

  const historyHtml = cmds.length ? cmds.map(c => {
    const sum = summarizeCmdResult(c);
    const hasResult = c.result && typeof c.result === 'object' && Object.keys(c.result).length > 0;
    return `<div class="feed-item" style="flex-direction:column; align-items:stretch; gap:6px;">
      <div style="display:flex; justify-content:space-between; align-items:center; gap:8px;">
        <span><strong class="mono">${esc(c.action)}</strong> <span style="font-size:0.74rem; color:var(--dim);">by ${esc(c.issued_by)} · ${esc(fmtDate(c.completed_at || c.created_at))}</span></span>
        <span class="badge badge-${esc(c.status)}">${esc(c.status)}</span>
      </div>
      ${sum ? `<div style="font-size:0.78rem; color:var(--text);">${esc(sum)}</div>` : (c.status === 'pending' ? `<div style="font-size:0.74rem; color:var(--muted);">${ep.is_online ? 'Waiting for next ~4s agent poll...' : 'Waiting — endpoint agent is offline.'}</div>` : '')}
      ${hasResult ? `<details><summary style="cursor:pointer; font-size:0.72rem; color:var(--dim);">View raw JSON result</summary><pre class="code-block" style="margin-top:6px; max-height:180px; font-size:0.72rem;">${esc(JSON.stringify(c.result, null, 2))}</pre></details>` : ''}
    </div>`;
  }).join('') : '<div class="feed-item" style="color:var(--muted);">No commands issued yet.</div>';

  document.getElementById('drawer-body').innerHTML = `
    ${livenessBanner}
    <div style="display:flex; flex-wrap:wrap; gap:8px; margin-bottom:18px;">
      ${actions.map(([act, label, cls]) => `<button class="btn btn-sm ${cls}" onclick="sendMDM('${esc(ep.id)}','${esc(act)}')">${esc(label)}</button>`).join('')}
    </div>
    <div style="padding:12px; border:1px solid rgba(239,68,68,0.3); border-radius:10px; background:rgba(239,68,68,0.06); margin-bottom:16px;">
      <div style="font-size:0.78rem; font-weight:700; color:#fca5a5; margin-bottom:8px;">Decommission / Remove Host</div>
      <div style="display:flex; flex-wrap:wrap; gap:8px;">
        <button class="btn btn-sm btn-danger" onclick="removeEndpoint('${esc(ep.id)}','${esc(ep.hostname)}','uninstall')" data-tip="Queue remote self_uninstall: removes Scheduled Task/systemd/launchd, lifts isolation rules, deletes config, and auto-removes endpoint from fleet.">Remote Uninstall &amp; Remove</button>
        <button class="btn btn-sm" onclick="removeEndpoint('${esc(ep.id)}','${esc(ep.hostname)}','remove')" data-tip="Immediately delete this host from the MDM fleet (use if the host is already wiped or offline).">Force Remove from Fleet</button>
      </div>
    </div>
    <h4 style="margin-bottom:8px;">Telemetry Snapshot</h4>
    <div class="code-block" style="margin-bottom:16px;">${esc(JSON.stringify({ os: ep.os_version, ip: ep.ip_address, agent_version: ep.agent_version, is_online: ep.is_online, posture: ep.posture_score, telemetry: ep.telemetry, defender: ep.defender_status, firewall: ep.firewall_status }, null, 2))}</div>
    <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:8px;">
      <h4 style="margin:0;">MDM Command History</h4>
      ${pendingCount ? `<button class="btn btn-sm" onclick="clearPendingCommands('${esc(ep.id)}')">Clear Pending (${pendingCount})</button>` : ''}
    </div>
    <div class="feed-list">${historyHtml}</div>
  `;
  document.getElementById('ep-drawer-backdrop').classList.add('open');
};

window.sendMDM = async function (epId, action) {
  try {
    const res = await api(`/api/endpoints/${encodeURIComponent(epId)}/command`, { method: 'POST', body: JSON.stringify({ action, params: {} }) });
    setWorkDockOpen(true);
    fetchActivities();
    if (res.endpoint_online === false) {
      showToast(`Queued ${action} — host is OFFLINE and will run once the agent reconnects.`, true);
    } else {
      showToast(`Dispatched ${action} — live progress open below.`);
    }
    await openEndpointDrawer(epId, true);
  } catch (e) { showToast(e.message, true); }
};

/* ---------- 3. Threats & Quarantine ---------- */
async function loadThreatsAndQuarantine() {
  const [{ threats }, { items }] = await Promise.all([api('/api/threats'), api('/api/quarantine')]);
  document.getElementById('threats-tbody').innerHTML = threats.length ? threats.map(t => `<tr>
    <td><span class="badge badge-${esc(t.severity)}">${esc(t.severity)}</span></td>
    <td class="mono">${esc(t.engine)}</td>
    <td><strong>${esc(t.title)}</strong><div style="font-size:0.74rem;color:var(--dim);">${esc(t.category)}</div></td>
    <td class="mono" style="font-size:0.76rem;">${esc(t.hostname || 'server')}<br/>${esc(t.file_path || '')}</td>
    <td><span class="badge badge-${esc(t.status)}">${esc(t.status)}</span></td>
    <td style="font-size:0.76rem;color:var(--muted);">${esc(fmtDate(t.detected_at))}</td>
    <td>
      <button class="btn btn-sm" onclick="setThreatStatus('${esc(t.id)}','remediated')">Remediate</button>
      <button class="btn btn-sm" onclick="setThreatStatus('${esc(t.id)}','false_positive')">FP</button>
    </td>
  </tr>`).join('') : '<tr><td colspan="7" style="color:var(--muted);text-align:center;">No threats recorded.</td></tr>';

  document.getElementById('quarantine-tbody').innerHTML = items.length ? items.map(q => `<tr>
    <td class="mono">${esc(q.vault_id)}</td>
    <td>${esc(q.hostname || '—')}</td>
    <td class="mono" style="font-size:0.76rem;">${esc(q.original_path)}</td>
    <td class="mono" style="font-size:0.72rem;">${esc((q.sha256 || '').slice(0, 16))}…</td>
    <td><span class="badge badge-${esc(q.status)}">${esc(q.status)}</span></td>
    <td>${q.status === 'quarantined' ? `<button class="btn btn-sm" onclick="restoreQ('${esc(q.id)}')">Restore</button>` : '—'}</td>
  </tr>`).join('') : '<tr><td colspan="6" style="color:var(--muted);text-align:center;">Quarantine vault is empty.</td></tr>';
}

window.setThreatStatus = async function (id, status) {
  await api(`/api/threats/${encodeURIComponent(id)}`, { method: 'PATCH', body: JSON.stringify({ status }) });
  showToast(`Threat marked ${status}`);
  loadThreatsAndQuarantine();
};

window.restoreQ = async function (id) {
  await api(`/api/quarantine/${encodeURIComponent(id)}/restore`, { method: 'POST' });
  showToast('Restore command queued');
  loadThreatsAndQuarantine();
};

/* ---------- 3B. 7-Layer Ransomware Shield ---------- */
async function loadRansomware() {
  const data = await api('/api/ransomware/status');
  const score = data.shield_score ?? 0;
  document.getElementById('rw-score-text').textContent = score;
  const circ = 339.29;
  document.getElementById('rw-ring').setAttribute('stroke-dashoffset', String(circ * (1 - score / 100)));

  document.getElementById('rw-layers-grid').innerHTML = (data.layers || []).map(l => `
    <div class="glass feature-card">
      <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:6px;">
        <span class="mono" style="font-size:0.74rem; color:var(--dim);">LAYER ${esc(l.layer)}</span>
        <span class="badge badge-${l.status === 'active' ? 'ok' : (l.status === 'ready' ? 'info' : 'warn')}">${esc(l.status)}</span>
      </div>
      <h3 style="font-size:0.96rem; margin-bottom:4px;">${esc(l.name)}</h3>
      <p style="font-size:0.8rem;">${esc(l.detail)}</p>
    </div>
  `).join('');

  document.getElementById('rw-events-tbody').innerHTML = (data.events || []).length ? data.events.map(e => `<tr>
    <td class="mono">${esc(e.layer)}</td>
    <td><strong>${esc(e.title)}</strong></td>
    <td><span class="badge badge-ok">${esc(e.confidence)}%</span></td>
    <td class="mono">${esc(e.recovered_files_count || 0)}</td>
    <td style="font-size:0.75rem;color:var(--muted);">${esc(fmtDate(e.created_at))}</td>
  </tr>`).join('') : '<tr><td colspan="5" style="color:var(--muted);text-align:center;">No events yet. Run the Safe 7-Layer Drill above!</td></tr>';

  document.getElementById('rw-snaps-tbody').innerHTML = (data.snapshots || []).length ? data.snapshots.map(s => `<tr>
    <td class="mono">${esc(s.snapshot_id)}</td>
    <td class="mono" style="font-size:0.74rem;">${esc(s.folder_path)}</td>
    <td class="mono">${esc(s.files_count)}</td>
    <td><span class="badge badge-ok">${esc(s.status)}</span></td>
    <td style="font-size:0.75rem;color:var(--muted);">${esc(fmtDate(s.created_at))}</td>
  </tr>`).join('') : '<tr><td colspan="5" style="color:var(--muted);text-align:center;">No snapshots yet.</td></tr>';
}

/* ---------- 3C. Malicious Website & Multi-DNS Shield ---------- */
async function loadWebShield() {
  const q = (document.getElementById('ws-search') || {}).value || '';
  const stFilter = (document.getElementById('ws-status-filter') || {}).value || '';
  const [st, domRes, feedRes, dnsRes] = await Promise.all([
    api('/api/webshield/status'),
    api(`/api/webshield/domains?q=${encodeURIComponent(q)}&status=${encodeURIComponent(stFilter)}&limit=100`),
    api('/api/webshield/feeds'),
    api('/api/webshield/dns'),
  ]);

  document.getElementById('ws-kpi-grid').innerHTML = [
    ['Blocked Sites', st.blocked_domains, 'Auto-scraped + manual', '#fca5a5'],
    ['Safe Overrides', st.safe_allowed_domains, 'Immune to future scrapes', '#86efac'],
    ['Active Threat Feeds', st.active_feeds, 'URLhaus, PhishArmy, OpenPhish, TIF, Miners', ''],
    ['Connected DNS', `${st.dns_connectors_enabled} / ${st.dns_connectors_total}`, 'Pi-hole / Technitium / AdGuard', ''],
  ].map(([l, v, s, c]) => `<div class="glass kpi-card"><div class="kpi-label">${esc(l)}</div><div class="kpi-val" style="${c ? 'color:' + c : ''}">${esc(v)}</div><div class="kpi-sub">${esc(s)}</div></div>`).join('');

  const fu = st.feed_urls || {};
  document.getElementById('ws-feed-urls').innerHTML = [
    ['Pi-hole v6 / Technitium / Unbound (domains)', fu.domains],
    ['Hosts File (0.0.0.0 format)', fu.hosts],
    ['AdGuard Home / uBlock (adblock)', fu.adblock],
    ['BIND / Unbound RPZ Zone', fu.rpz],
  ].map(([lbl, u]) => `<div><label>${esc(lbl)}</label><div class="code-block">${esc(u)}</div></div>`).join('');

  document.getElementById('ws-dns-tbody').innerHTML = (dnsRes.connectors || []).map(c => `<tr>
    <td><strong>${esc(c.name)}</strong></td>
    <td class="mono">${esc(c.provider)}</td>
    <td class="mono" style="font-size:0.74rem;">${esc(c.url)}</td>
    <td><span class="badge badge-${c.enabled ? 'ok' : 'warn'}">${esc(c.last_status || (c.enabled ? 'enabled' : 'needs pw'))}</span></td>
    <td>
      <button class="btn btn-sm" onclick="testDNS('${esc(c.id)}')">Test</button>
      <button class="btn btn-sm btn-danger" onclick="delDNS('${esc(c.id)}')">×</button>
    </td>
  </tr>`).join('') || '<tr><td colspan="5" style="color:var(--muted);text-align:center;">No DNS connectors yet.</td></tr>';

  document.getElementById('ws-feeds-tbody').innerHTML = (feedRes.feeds || []).map(f => `<tr>
    <td><strong>${esc(f.name)}</strong>${f.last_error ? `<div style="font-size:0.7rem;color:#fca5a5;">${esc(f.last_error)}</div>` : ''}</td>
    <td><span class="badge badge-info">${esc(f.category)}</span></td>
    <td class="mono">${esc(f.domain_count)}</td>
    <td style="font-size:0.74rem;color:var(--muted);">${esc(fmtDate(f.last_synced))}</td>
  </tr>`).join('');

  document.getElementById('ws-domains-tbody').innerHTML = (domRes.domains || []).length ? domRes.domains.map(d => `<tr>
    <td class="mono"><strong>${esc(d.domain)}</strong></td>
    <td><span class="badge badge-${d.status === 'blocked' ? 'critical' : 'ok'}">${d.status === 'blocked' ? 'Blocked' : 'Safe Allowed'}</span></td>
    <td><span class="badge badge-muted">${esc(d.category)}</span></td>
    <td style="font-size:0.76rem;color:var(--muted);">${esc(d.source)}${d.unblocked_reason ? ' — ' + esc(d.unblocked_reason) : (d.reason ? ' — ' + esc(d.reason) : '')}</td>
    <td>${d.status === 'blocked'
      ? `<button class="btn btn-sm btn-primary" onclick="quickUnblockDomain('${esc(d.domain)}')">Unblock (Safe)</button>`
      : `<button class="btn btn-sm btn-danger" onclick="quickBlockDomain('${esc(d.domain)}')">Re-Block</button>`}</td>
  </tr>`).join('') : '<tr><td colspan="5" style="color:var(--muted);text-align:center;">No domains match. Click "Scrape Internet Malicious Sites Now" to populate live blocklists.</td></tr>';
}

window.testDNS = async (id) => {
  const r = await api(`/api/webshield/dns/${encodeURIComponent(id)}/test`, { method: 'POST' });
  showToast(r.detail || (r.ok ? 'OK' : 'Failed'), !r.ok);
  loadWebShield();
};
window.delDNS = async (id) => { await api(`/api/webshield/dns/${encodeURIComponent(id)}`, { method: 'DELETE' }); loadWebShield(); };
window.quickUnblockDomain = async (dom) => {
  await api('/api/webshield/domains/unblock', { method: 'POST', body: JSON.stringify({ domain: dom, reason: 'Marked safe via dashboard' }) });
  showToast(`Unblocked ${dom} (marked safe & immune to future scrapes)`);
  loadWebShield(); fetchActivities();
};
window.quickBlockDomain = async (dom) => {
  await api('/api/webshield/domains/block', { method: 'POST', body: JSON.stringify({ domain: dom, reason: 'Re-blocked via dashboard' }) });
  showToast(`Blocked ${dom}`);
  loadWebShield(); fetchActivities();
};

/* ---------- 4. IDS & Playbooks ---------- */
async function loadIDS() {
  const [evRes, ruleRes, pbRes, blkRes] = await Promise.all([
    api('/api/ids/events'), api('/api/ids/rules'), api('/api/playbooks'), api('/api/blocked-ips'),
  ]);
  document.getElementById('ids-events-tbody').innerHTML = evRes.events.length ? evRes.events.map(e => `<tr>
    <td><span class="badge badge-${esc(e.severity)}">${esc(e.severity)}</span></td>
    <td class="mono">${esc(e.source)}</td>
    <td class="mono">${esc(e.signature_id)}</td>
    <td>${esc(e.message)}</td>
    <td class="mono" style="font-size:0.76rem;">${esc(e.src_ip)} → ${esc(e.dst_ip)}${e.dst_port ? ':' + esc(e.dst_port) : ''}</td>
    <td class="mono" style="font-size:0.74rem;">${esc(e.action_taken)}</td>
    <td>${e.acknowledged ? '<span class="badge badge-muted">Ack</span>' : `<button class="btn btn-sm" onclick="ackIDS('${esc(e.id)}')">Ack</button>`}</td>
  </tr>`).join('') : '<tr><td colspan="7" style="color:var(--muted);text-align:center;">No IDS events recorded yet.</td></tr>';

  document.getElementById('ids-rules-tbody').innerHTML = ruleRes.rules.map(r => `<tr>
    <td class="mono">${esc(r.sid)}</td>
    <td>${esc(r.name)}</td>
    <td><span class="badge badge-${esc(r.severity)}">${esc(r.severity)}</span></td>
    <td class="mono">${esc(r.auto_action)}</td>
    <td><button class="btn btn-sm ${r.enabled ? 'btn-primary' : ''}" onclick="toggleRule('${esc(r.id)}', ${!r.enabled})">${r.enabled ? 'ON' : 'OFF'}</button></td>
  </tr>`).join('');

  document.getElementById('playbooks-list').innerHTML = pbRes.playbooks.map(pb => `
    <div class="feed-item">
      <span><strong>${esc(pb.name)}</strong><br/><span style="color:var(--dim);font-size:0.74rem;">Trigger: ${esc(pb.trigger_source)} ≥ ${esc(pb.min_severity)} · Runs: ${esc(pb.trigger_count)}</span></span>
      <button class="btn btn-sm ${pb.enabled ? 'btn-primary' : ''}" onclick="togglePB('${esc(pb.id)}', ${!pb.enabled})">${pb.enabled ? 'ON' : 'OFF'}</button>
    </div>
  `).join('');

  document.getElementById('blocked-ips-list').innerHTML = blkRes.blocked_ips.length ? blkRes.blocked_ips.map(b => `
    <div class="feed-item">
      <span><strong class="mono">${esc(b.ip_address)}</strong> — ${esc(b.reason)}</span>
      <button class="btn btn-sm btn-danger" onclick="unblockIP('${esc(b.id)}')">Unblock</button>
    </div>
  `).join('') : '<div class="feed-item" style="color:var(--muted);">No blocked IPs.</div>';
}

window.ackIDS = async (id) => { await api(`/api/ids/events/${encodeURIComponent(id)}/ack`, { method: 'POST' }); loadIDS(); };
window.toggleRule = async (id, en) => { await api(`/api/ids/rules/${encodeURIComponent(id)}`, { method: 'PATCH', body: JSON.stringify({ enabled: en }) }); loadIDS(); };
window.togglePB = async (id, en) => { await api(`/api/playbooks/${encodeURIComponent(id)}?enabled=${en}`, { method: 'PATCH' }); loadIDS(); };
window.unblockIP = async (id) => { await api(`/api/blocked-ips/${encodeURIComponent(id)}`, { method: 'DELETE' }); loadIDS(); };

/* ---------- 5. Cross-VLAN Scanner & SVG Topology ---------- */
async function loadVlansAndHosts() {
  const [{ vlans }, { hosts }, relayRes] = await Promise.all([
    api('/api/vlans'),
    api('/api/network/hosts'),
    api('/api/relays').catch(() => ({ relays: [] })),
  ]);
  const sel = document.getElementById('scan-relay-target');
  if (sel) {
    const prev = sel.value;
    sel.innerHTML = '<option value="">Direct Control Plane (Self-Hosted LAN)</option>' +
      (relayRes.relays || []).map(r => `<option value="${esc(r.id)}">Relay: ${esc(r.site_name)} (${esc(r.hostname)}) — ${esc(r.status)}</option>`).join('');
    if (prev) sel.value = prev;
  }
  document.getElementById('vlans-tbody').innerHTML = vlans.map(v => `<tr>
    <td><input type="checkbox" class="vlan-chk" value="${esc(v.id)}" style="width:auto;" /></td>
    <td class="mono"><strong>${esc(v.vlan_tag)}</strong></td>
    <td>${esc(v.name)}</td>
    <td class="mono">${esc(v.cidr)}</td>
    <td><span class="badge badge-info">${esc(v.zone)}</span></td>
    <td>${esc(v.host_count || 0)}</td>
    <td style="font-size:0.76rem;color:var(--muted);">${esc(fmtDate(v.last_scanned))}</td>
    <td><button class="btn btn-sm btn-danger" onclick="delVlan('${esc(v.id)}')">×</button></td>
  </tr>`).join('');

  renderTopologySVG(vlans);

  document.getElementById('hosts-tbody').innerHTML = hosts.length ? hosts.map(h => `<tr>
    <td class="mono"><strong>${esc(h.ip_address)}</strong></td>
    <td class="mono" style="font-size:0.76rem;">${esc(h.mac_address || '—')}<br/><span style="color:var(--dim);">${esc(h.vendor || 'Unknown')}</span></td>
    <td>${esc(h.hostname || '—')}<br/><span style="font-size:0.74rem;color:var(--dim);">${esc(h.os_guess || '')}</span></td>
    <td class="mono" style="font-size:0.76rem;">${esc((h.open_ports || []).join(', ') || 'none')}</td>
    <td><span class="badge badge-${h.risk_score >= 40 ? 'critical' : (h.risk_score >= 15 ? 'medium' : 'ok')}">${esc(h.risk_score)}</span></td>
    <td style="font-size:0.75rem;">${esc((h.risk_findings || []).map(r => r.title).slice(0, 2).join('; ') || 'Clean')}</td>
    <td>${h.managed_endpoint_id ? '<span class="badge badge-ok">Protected</span>' : (h.is_rogue ? '<span class="badge badge-rogue">Unmanaged</span>' : '<span class="badge badge-muted">Infra</span>')}</td>
  </tr>`).join('') : '<tr><td colspan="7" style="color:var(--muted);text-align:center;">No hosts scanned yet. Click Scan Selected / All VLANs or enter 127.0.0.1/32 above.</td></tr>';
}

function renderTopologySVG(vlans) {
  const svg = document.getElementById('vlan-topo-svg');
  if (!svg) return;
  const cx = 460, cy = 48;
  const zoneColor = { management: '#22c55e', trusted: '#06b6d4', servers: '#38bdf8', k3s: '#a78bfa', vpn: '#34d399', iot: '#f59e0b', cameras: '#fb923c', guest: '#ef4444', dmz: '#f43f5e', sandbox: '#e879f9' };
  const n = Math.max(1, vlans.length);
  let out = `<rect x="${cx - 105}" y="${cy - 22}" width="210" height="44" rx="10" fill="#0b1220" stroke="#22c55e" stroke-width="2"/>`;
  out += `<text x="${cx}" y="${cy + 5}" text-anchor="middle" fill="#e2e8f0" font-size="13" font-weight="700">ERTech Core Gateway / IDS</text>`;
  vlans.forEach((v, i) => {
    const col = zoneColor[v.zone] || '#94a3b8';
    const x = 40 + ((840) / Math.max(1, n - 1 || 1)) * (n === 1 ? 0.5 : i);
    const y = (i % 2 === 0) ? 148 : 210;
    out += `<line x1="${cx}" y1="${cy + 22}" x2="${x}" y2="${y - 20}" stroke="${col}" stroke-opacity="0.45" stroke-width="1.5"/>`;
    out += `<rect x="${x - 36}" y="${y - 20}" width="72" height="40" rx="8" fill="#0e1525" stroke="${col}" stroke-width="1.6"/>`;
    out += `<text x="${x}" y="${y - 3}" text-anchor="middle" fill="#e2e8f0" font-size="11" font-weight="700">V${esc(v.vlan_tag)}</text>`;
    out += `<text x="${x}" y="${y + 12}" text-anchor="middle" fill="#94a3b8" font-size="9">${esc(v.host_count || 0)} hosts</text>`;
  });
  svg.innerHTML = out;
}

window.delVlan = async (id) => { await api(`/api/vlans/${encodeURIComponent(id)}`, { method: 'DELETE' }); loadVlansAndHosts(); };

/* ---------- 5B. Private Network Relays ---------- */
async function loadRelays() {
  const { relays } = await api('/api/relays');
  const tbody = document.getElementById('relays-tbody');
  if (!tbody) return;
  tbody.innerHTML = relays.length ? relays.map(r => `<tr>
    <td><strong>${esc(r.name)}</strong><div style="font-size:0.74rem;color:var(--dim);">${esc(r.site_name)}</div></td>
    <td>${esc(r.hostname)}<br/><span class="badge badge-muted">${esc(r.os_type)}</span></td>
    <td class="mono">${esc(r.ip_address || '—')}</td>
    <td class="mono" style="font-size:0.75rem;">${esc((r.reachable_cidrs || []).join(', ') || 'auto-detecting')}</td>
    <td class="mono">${esc(r.jobs_total || 0)}</td>
    <td><span class="badge badge-${r.status === 'online' ? 'ok' : 'muted'}">${esc(r.status)}</span></td>
    <td style="font-size:0.76rem;color:var(--muted);">${esc(fmtDate(r.last_seen))}</td>
    <td><button class="btn btn-sm btn-danger" onclick="delRelay('${esc(r.id)}')">Revoke</button></td>
  </tr>`).join('') : '<tr><td colspan="8" style="color:var(--muted);text-align:center;">No Relay Sensors enrolled yet. Click "+ Deploy New Relay Sensor" above.</td></tr>';
}
window.delRelay = async (id) => { await api(`/api/relays/${encodeURIComponent(id)}`, { method: 'DELETE' }); showToast('Relay revoked'); loadRelays(); };

/* ---------- 5C. Autonomous AI Teams & Patching ---------- */
async function loadAITeams() {
  const [st, vRes, pRes, qaRes, rRes] = await Promise.all([
    api('/api/ai/status'),
    api('/api/ai/vulnerabilities'),
    api('/api/ai/patches'),
    api('/api/ai/qa-runs'),
    api('/api/ai/releases'),
  ]);
  const sch = st.scheduler || {};
  document.getElementById('ai-team1-stats').innerHTML = `
    <div class="feed-item"><span>Scheduler: <strong>${sch.running ? 'ACTIVE' : 'PAUSED'}</strong> · Next audit: ${esc(sch.next_audit_in_sec)}s</span><span class="badge badge-${sch.running ? 'ok' : 'muted'}">v${esc(st.latest_release?.version || '3.0.0')}</span></div>
    <div class="feed-item"><span>Pending Patches: <strong>${esc(st.counts?.pending_patches || 0)}</strong></span><span>Latest QA: <span class="badge badge-${st.latest_qa?.status === 'passed' ? 'ok' : 'warn'}">${esc(st.latest_qa?.status || 'none')}</span></span></div>
  `;
  document.getElementById('ai-team2-stats').innerHTML = `
    <div class="feed-item"><span>Open Vulns: <strong>${esc(st.counts?.open_vulnerabilities || 0)}</strong> · CISA KEV: <strong style="color:#fca5a5;">${esc(st.counts?.open_kev || 0)}</strong></span><span class="badge badge-info">Live Feeds</span></div>
    <div class="feed-item"><span>Last Scrape: ${esc(fmtDate(sch.last_intel_at))}</span><span>Next: ${esc(sch.next_intel_in_sec)}s</span></div>
  `;

  document.getElementById('patches-tbody').innerHTML = pRes.patches.length ? pRes.patches.map(p => `<tr>
    <td><span class="badge badge-${esc(p.severity)}">${esc(p.severity)}</span></td>
    <td class="mono">${esc(p.created_by_agent)}</td>
    <td class="mono">${esc(p.category)}</td>
    <td><strong>${esc(p.title)}</strong><div style="font-size:0.73rem;color:var(--dim);">${esc(p.target_file || '')}</div></td>
    <td><span class="badge badge-${p.status === 'applied' ? 'ok' : (p.status === 'rolled_back' ? 'critical' : (p.status === 'pending' ? 'warn' : 'muted'))}">${esc(p.status)}</span></td>
    <td style="font-size:0.74rem;color:var(--muted);">${esc((p.qa_output || '—').slice(0, 80))}</td>
    <td>${p.status === 'pending' ? `<button class="btn btn-sm btn-primary" onclick="applyPatch('${esc(p.id)}')">Apply</button> <button class="btn btn-sm btn-danger" onclick="rejectPatch('${esc(p.id)}')">Reject</button>` : '—'}</td>
  </tr>`).join('') : '<tr><td colspan="7" style="color:var(--muted);text-align:center;">No patch proposals yet. Run Team 1 or Team 2 above.</td></tr>';

  document.getElementById('vulns-tbody').innerHTML = vRes.vulnerabilities.length ? vRes.vulnerabilities.map(v => `<tr>
    <td class="mono"><strong>${esc(v.cve_id)}</strong>${v.is_kev ? ' <span class="badge badge-critical">KEV</span>' : ''}</td>
    <td class="mono">${esc(v.source)}</td>
    <td><span class="badge badge-${esc(v.severity)}">${esc(v.severity)}</span></td>
    <td><strong>${esc(v.title)}</strong><div style="font-size:0.73rem;color:var(--dim);">${esc(v.affected_component || '')}</div></td>
    <td class="mono" style="font-size:0.74rem;">${esc((v.matched_assets || []).slice(0, 3).join(', ') || '—')}</td>
    <td><span class="badge badge-${v.patch_status === 'patched' ? 'ok' : (v.patch_status === 'open' ? 'warn' : 'muted')}">${esc(v.patch_status)}</span></td>
    <td>${v.patch_status === 'open' ? `<button class="btn btn-sm" onclick="markVuln('${esc(v.id)}','patched')">Mark Patched</button>` : '—'}</td>
  </tr>`).join('') : '<tr><td colspan="7" style="color:var(--muted);text-align:center;">No vulnerabilities recorded yet. Click Scrape Live CVEs above.</td></tr>';

  document.getElementById('qa-tbody').innerHTML = qaRes.qa_runs.length ? qaRes.qa_runs.map(q => `<tr>
    <td><span class="badge badge-${q.status === 'passed' ? 'ok' : 'critical'}">${esc(q.status)}</span></td>
    <td class="mono">${esc(q.passed_tests)}/${esc(q.total_tests)}</td>
    <td class="mono">${esc(q.duration_sec)}s</td>
    <td class="mono" style="font-size:0.74rem;">${esc(q.triggered_by)}</td>
    <td style="font-size:0.74rem;color:var(--muted);">${esc(fmtDate(q.created_at))}</td>
  </tr>`).join('') : '<tr><td colspan="5" style="color:var(--muted);text-align:center;">No QA runs yet.</td></tr>';

  document.getElementById('releases-list').innerHTML = rRes.releases.map(r => `
    <div class="feed-item">
      <span><strong class="mono">v${esc(r.version)}</strong> <span class="badge badge-info">${esc(r.channel)}</span><br/><span style="font-size:0.73rem;color:var(--dim);">${esc(r.changelog || '')}</span></span>
      <button class="btn btn-sm btn-primary" onclick="rolloutRel('${esc(r.id)}')">Rollout Fleet</button>
    </div>
  `).join('');
}

window.applyPatch = async (id) => {
  try {
    const r = await api(`/api/ai/patches/${encodeURIComponent(id)}/apply`, { method: 'POST' });
    showToast(`Patch ${r.status}: ${r.qa_output || ''}`, !r.ok);
    loadAITeams();
  } catch (e) { showToast(e.message, true); }
};
window.rejectPatch = async (id) => { await api(`/api/ai/patches/${encodeURIComponent(id)}/reject`, { method: 'POST' }); loadAITeams(); };
window.markVuln = async (id, st) => { await api(`/api/ai/vulnerabilities/${encodeURIComponent(id)}`, { method: 'PATCH', body: JSON.stringify({ patch_status: st }) }); loadAITeams(); };
window.rolloutRel = async (id) => {
  const r = await api(`/api/ai/releases/${encodeURIComponent(id)}/rollout`, { method: 'POST' });
  showToast(`Queued self_update on ${r.commands_queued} outdated endpoint(s)`);
};

/* ---------- 6. Policies ---------- */
async function loadPolicies() {
  const { policies } = await api('/api/policies');
  document.getElementById('policies-list').innerHTML = policies.map(p => `
    <div class="glass feature-card">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;">
        <h3>${esc(p.name)}</h3><span class="badge badge-info">${esc(p.scan_schedule)}</span>
      </div>
      <div style="display:flex;flex-wrap:wrap;gap:6px;">
        <span class="badge ${p.realtime_protection ? 'badge-ok' : 'badge-muted'}">Realtime</span>
        <span class="badge ${p.ransomware_canary ? 'badge-ok' : 'badge-muted'}">Canary</span>
        <span class="badge ${p.windows_asr ? 'badge-ok' : 'badge-muted'}">ASR</span>
        <span class="badge ${p.firewall_enforced ? 'badge-ok' : 'badge-muted'}">Firewall</span>
        <span class="badge ${p.ids_enabled ? 'badge-ok' : 'badge-muted'}">IDS</span>
        <span class="badge ${p.auto_quarantine ? 'badge-ok' : 'badge-muted'}">Auto-Q</span>
        <span class="badge ${p.auto_isolate_on_critical ? 'badge-warn' : 'badge-muted'}">Auto-Isolate</span>
      </div>
    </div>
  `).join('');
}

/* ---------- 7. Enrollment Tokens ---------- */
async function loadTokens() {
  const { tokens } = await api('/api/enrollment-tokens');
  document.getElementById('tokens-tbody').innerHTML = tokens.length ? tokens.map(t => `<tr>
    <td><strong>${esc(t.label)}</strong></td>
    <td class="mono">${esc(t.uses)} / ${esc(t.max_uses)}</td>
    <td style="font-size:0.78rem;color:var(--muted);">${esc(fmtDate(t.expires_at))}</td>
    <td><span class="badge badge-${t.revoked ? 'critical' : 'ok'}">${t.revoked ? 'Revoked' : 'Active'}</span></td>
    <td>${t.revoked ? '—' : `<button class="btn btn-sm btn-danger" onclick="revokeTok('${esc(t.id)}')">Revoke</button>`}</td>
  </tr>`).join('') : '<tr><td colspan="5" style="color:var(--muted);text-align:center;">No enrollment tokens yet.</td></tr>';
}

window.revokeTok = async (id) => { await api(`/api/enrollment-tokens/${encodeURIComponent(id)}/revoke`, { method: 'POST' }); showToast('Token revoked'); loadTokens(); };

/* ---------- 8. Audit Log ---------- */
async function loadAudit() {
  const { logs } = await api('/api/audit-logs');
  document.getElementById('audit-tbody').innerHTML = logs.map(l => `<tr>
    <td style="font-size:0.76rem;color:var(--muted);">${esc(fmtDate(l.created_at))}</td>
    <td class="mono">${esc(l.actor)}</td>
    <td><span class="badge badge-info">${esc(l.action)}</span></td>
    <td class="mono" style="font-size:0.76rem;">${esc(l.target || '—')}</td>
    <td class="mono" style="font-size:0.76rem;">${esc(l.ip || '—')}</td>
  </tr>`).join('');
}

/* ---------- 9. Settings & SaaS Management ---------- */
async function loadSettings() {
  if (!currentUser) return;
  document.getElementById('org-profile-info').innerHTML = `
    <p><strong>Organization:</strong> ${esc(currentUser.org_name)}</p>
    <p><strong>Slug:</strong> <code class="mono">${esc(currentUser.org_slug)}</code></p>
    <p><strong>Signed in as:</strong> ${esc(currentUser.name)} (${esc(currentUser.email)})</p>
    <p><strong>Role:</strong> <span class="badge badge-info">${esc(currentUser.role)}</span></p>
  `;
  try {
    const usage = await api('/api/org/usage');
    const lim = usage.limits || {};
    const u = usage.usage || {};
    const items = [
      ['Plan', String(lim.name || usage.plan).toUpperCase(), `$${lim.price_monthly ?? 0}/mo`],
      ['Endpoints', `${u.endpoints} / ${lim.max_endpoints}`, 'Protected hosts'],
      ['LAN Relays', `${u.relays} / ${lim.max_relays}`, 'NAT-traversing sensors'],
      ['VLANs', `${u.vlans} / ${lim.max_vlans}`, 'Configured subnets'],
      ['Team Users', `${u.users} / ${lim.max_users}`, 'RBAC accounts'],
      ['API Keys', `${u.api_keys} / ${lim.max_api_keys}`, 'Active scoped keys'],
    ];
    document.getElementById('plan-usage-grid').innerHTML = items.map(([l, v, s]) =>
      `<div class="glass kpi-card"><div class="kpi-label">${esc(l)}</div><div class="kpi-val" style="font-size:1.35rem;">${esc(v)}</div><div class="kpi-sub">${esc(s)}</div></div>`
    ).join('');
  } catch {}

  try {
    const { users } = await api('/api/auth/users');
    document.getElementById('team-users-list').innerHTML = users.map(u =>
      `<div class="feed-item"><span><strong>${esc(u.name)}</strong> (${esc(u.email)})</span><span class="badge badge-info">${esc(u.role)}</span></div>`
    ).join('');
  } catch { document.getElementById('team-users-list').innerHTML = '<div class="feed-item" style="color:var(--muted);">Admin role required.</div>'; }

  try {
    const { api_keys } = await api('/api/org/api-keys');
    document.getElementById('apikeys-list').innerHTML = api_keys.length ? api_keys.map(k =>
      `<div class="feed-item"><span><strong class="mono">${esc(k.key_prefix)}…</strong> ${esc(k.name)}</span>${k.revoked ? '<span class="badge badge-muted">Revoked</span>' : `<button class="btn btn-sm btn-danger" onclick="revokeKey('${esc(k.id)}')">Revoke</button>`}</div>`
    ).join('') : '<div class="feed-item" style="color:var(--muted);">No API keys created yet.</div>';
  } catch {}

  try {
    const { webhooks } = await api('/api/org/webhooks');
    document.getElementById('webhooks-list').innerHTML = webhooks.length ? webhooks.map(w =>
      `<div class="feed-item"><span><strong>${esc(w.name)}</strong><br/><span class="mono" style="font-size:0.72rem;color:var(--dim);">${esc(w.url)}</span></span><button class="btn btn-sm btn-danger" onclick="delWebhook('${esc(w.id)}')">Delete</button></div>`
    ).join('') : '<div class="feed-item" style="color:var(--muted);">No webhooks configured yet.</div>';
  } catch {}
  loadEmailAlertsSettings();
}

async function loadHardeningStrip() {
  const el = document.getElementById('hardening-badges');
  if (!el) return;
  try {
    const h = await api('/api/hardening/status');
    el.innerHTML = `
      <span class="badge badge-ok">Hardening ${esc(h.score)}/100</span>
      <span class="badge badge-ok">L7 WAF + Brute-Force Lockout</span>
      <span class="badge ${h.email_active ? 'badge-ok' : 'badge-warn'}">Email Alerts: ${esc(h.email_recipient)}</span>
    `;
  } catch {}
}

async function loadEmailAlertsSettings() {
  const badge = document.getElementById('email-alert-badge');
  const histEl = document.getElementById('email-history-list');
  const chkEl = document.getElementById('hardening-checklist');
  try {
    const [{ config: c }, { history }, hs] = await Promise.all([
      api('/api/alerts/email/config'),
      api('/api/alerts/email/history'),
      api('/api/hardening/status'),
    ]);
    const configured = c.relay_configured || c.smtp_configured;
    if (badge) {
      badge.className = `badge badge-${c.enabled && configured ? 'ok' : 'warn'}`;
      badge.textContent = c.enabled && configured ? `Active (${c.provider})` : (configured ? 'Disabled' : 'Not Configured');
    }
    if (document.getElementById('ea-recipient')) document.getElementById('ea-recipient').value = c.recipient_email || 'efrain.acetech@gmail.com';
    if (document.getElementById('ea-mode')) document.getElementById('ea-mode').value = c.alert_mode || 'post_remediation';
    if (document.getElementById('ea-min-sev')) document.getElementById('ea-min-sev').value = c.min_severity || 'high';
    if (document.getElementById('ea-provider')) document.getElementById('ea-provider').value = c.provider || 'cloudflare_relay';
    if (document.getElementById('ea-enabled')) document.getElementById('ea-enabled').checked = Boolean(c.enabled);
    if (document.getElementById('ea-cooldown')) document.getElementById('ea-cooldown').value = c.cooldown_sec ?? 1800;
    if (document.getElementById('ea-max-hour')) document.getElementById('ea-max-hour').value = c.max_per_hour ?? 4;

    if (histEl) {
      histEl.innerHTML = (history || []).length ? history.map(h =>
        `<div class="feed-item"><span><strong class="mono">${esc(h.severity)}</strong> ${esc(h.subject)}<div style="font-size:0.7rem;color:var(--dim);">${esc(h.recipient)} · ${esc(fmtDate(h.created_at))}</div></span><span class="badge badge-${h.status === 'sent' ? 'ok' : 'critical'}">${esc(h.status)}</span></div>`
      ).join('') : '<div class="feed-item" style="color:var(--muted);">No alert emails sent yet. Click Send Test Alert Email to verify delivery!</div>';
    }
    if (chkEl) {
      chkEl.innerHTML = (hs.checks || []).map(ch =>
        `<div class="feed-item"><span><strong>${esc(ch.name)}</strong><div style="font-size:0.71rem;color:var(--muted);">${esc(ch.detail)}</div></span><span class="badge badge-${ch.active ? 'ok' : 'warn'}">${ch.active ? 'ON' : 'ACTION'}</span></div>`
      ).join('');
    }
  } catch {}

  const form = document.getElementById('email-alerts-form');
  if (form && !form.dataset.bound) {
    form.dataset.bound = '1';
    form.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        await api('/api/alerts/email/config', {
          method: 'PUT',
          body: JSON.stringify({
            enabled: document.getElementById('ea-enabled').checked,
            recipient_email: document.getElementById('ea-recipient').value.trim(),
            alert_mode: document.getElementById('ea-mode')?.value || 'post_remediation',
            min_severity: document.getElementById('ea-min-sev').value,
            provider: document.getElementById('ea-provider').value,
            cooldown_sec: Number(document.getElementById('ea-cooldown').value) || 1800,
            max_per_hour: Number(document.getElementById('ea-max-hour')?.value) || 4,
          }),
        });
        showToast('Saved email alert settings');
        loadEmailAlertsSettings();
      } catch (err) { showToast(err.message, true); }
    });
  }
}

window.sendTestEmailAlert = async function () {
  try {
    showToast('Sending live test alert email...');
    const res = await api('/api/alerts/email/test', { method: 'POST' });
    showToast(`Test alert sent to ${res.recipient}!`);
    loadEmailAlertsSettings();
  } catch (err) { showToast(err.message, true); }
};

async function loadOverviewRecommendations() {
  const el = document.getElementById('overview-recs');
  if (!el) return;
  try {
    const res = await api('/api/recommendations?status=open');
    const items = (res.recommendations || []).slice(0, 6);
    if (!items.length) {
      el.innerHTML = '<div class="feed-item"><span style="color:var(--accent-text);">All clear — no open recommendations right now. Click Run Agent to re-audit.</span><span class="badge badge-ok">clean</span></div>';
      return;
    }
    el.innerHTML = items.map(r => `
      <div class="feed-item" style="gap:10px;">
        <span style="flex:1;">
          <span class="badge badge-${esc(r.severity)}">${esc(r.severity)}</span>
          <strong style="margin-left:6px;">${esc(r.title)}</strong>
          <div style="font-size:0.74rem; color:var(--muted); margin-top:2px;">${esc(r.hostname || 'fleet')} · ${esc(r.target_os)} · ${esc(r.category)}</div>
        </span>
        <div style="display:flex; gap:6px;">
          ${r.endpoint_id ? `<button class="btn btn-sm btn-primary" onclick="fixRecommendation('${esc(r.id)}')">Fix Now</button>` : ''}
        </div>
      </div>
    `).join('');
  } catch {}
}

window.switchPlan = async (plan) => {
  try {
    await api('/api/org/plan', { method: 'POST', body: JSON.stringify({ plan }) });
    showToast(`Plan switched to ${plan.toUpperCase()}`);
    loadSettings();
  } catch (e) { showToast(e.message, true); }
};
window.revokeKey = async (id) => { await api(`/api/org/api-keys/${encodeURIComponent(id)}/revoke`, { method: 'POST' }); showToast('API key revoked'); loadSettings(); };
window.delWebhook = async (id) => { await api(`/api/org/webhooks/${encodeURIComponent(id)}`, { method: 'DELETE' }); showToast('Webhook deleted'); loadSettings(); };

/* ---------- Bootstrap & Events ---------- */
function bindEvents() {
  document.querySelectorAll('.nav-item').forEach(btn => {
    btn.addEventListener('click', () => switchView(btn.dataset.view));
  });
  document.getElementById('btn-refresh').addEventListener('click', () => {
    apiCache.clear();
    forceFreshNext = true;
    Promise.resolve(loadCurrentView()).finally(() => { forceFreshNext = false; });
    fetchActivities();
    showToast('Refreshed live telemetry');
  });
  const helpBtn = document.getElementById('btn-help-menu');
  const helpMenu = document.getElementById('help-dropdown');
  if (helpBtn && helpMenu) {
    helpBtn.addEventListener('click', (e) => {
      e.stopPropagation();
      const open = helpMenu.classList.toggle('open');
      helpBtn.setAttribute('aria-expanded', String(open));
    });
    document.addEventListener('click', (e) => {
      const wrap = document.getElementById('help-menu-wrap');
      if (wrap && !wrap.contains(e.target)) window.closeHelpMenu();
    });
  }
  const aboutModal = document.getElementById('about-modal');
  if (aboutModal) {
    aboutModal.addEventListener('click', (e) => {
      if (e.target.id === 'about-modal') window.closeAboutModal();
    });
  }
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
      window.closeHelpMenu();
      window.closeAboutModal();
    }
  });
  document.getElementById('drawer-close').addEventListener('click', () => document.getElementById('ep-drawer-backdrop').classList.remove('open'));
  document.getElementById('ep-drawer-backdrop').addEventListener('click', (e) => {
    if (e.target.id === 'ep-drawer-backdrop') e.target.classList.remove('open');
  });

  // Auth tabs
  document.getElementById('tab-login').addEventListener('click', () => {
    document.getElementById('login-form').style.display = 'block';
    document.getElementById('signup-form').style.display = 'none';
    document.getElementById('tab-login').classList.add('btn-primary');
    document.getElementById('tab-signup').classList.remove('btn-primary');
  });
  document.getElementById('tab-signup').addEventListener('click', () => {
    document.getElementById('login-form').style.display = 'none';
    document.getElementById('signup-form').style.display = 'block';
    document.getElementById('tab-signup').classList.add('btn-primary');
    document.getElementById('tab-login').classList.remove('btn-primary');
  });

  document.getElementById('login-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    document.getElementById('auth-error').textContent = '';
    try {
      const res = await api('/api/auth/login', {
        method: 'POST',
        body: JSON.stringify({
          email: document.getElementById('login-email').value,
          password: document.getElementById('login-password').value,
        }),
      });
      onAuthed(res.user);
    } catch (err) { document.getElementById('auth-error').textContent = err.message; }
  });

  document.getElementById('signup-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    document.getElementById('auth-error').textContent = '';
    try {
      const res = await api('/api/auth/signup', {
        method: 'POST',
        body: JSON.stringify({
          org_name: document.getElementById('su-org').value,
          name: document.getElementById('su-name').value,
          email: document.getElementById('su-email').value,
          password: document.getElementById('su-pass').value,
        }),
      });
      onAuthed(res.user);
    } catch (err) { document.getElementById('auth-error').textContent = err.message; }
  });

  document.getElementById('btn-logout').addEventListener('click', async () => {
    await api('/api/auth/logout', { method: 'POST' });
    currentUser = null;
    if (ws) try { ws.close(); } catch {}
    showAuthGate();
  });

  // Scanners
  document.getElementById('btn-scan-path').addEventListener('click', async (e) => {
    const p = document.getElementById('scan-path-input').value.trim();
    if (!p) return showToast('Enter a path to scan', true);
    setWorkDockOpen(true);
    try {
      await withButtonBusy(e.currentTarget, 'Scanning...', async () => {
        const res = await api('/api/scan/path', { method: 'POST', body: JSON.stringify({ path: p, check_clamav: true }) });
        const box = document.getElementById('scan-result-box');
        box.style.display = 'block';
        box.textContent = JSON.stringify(res, null, 2);
        showToast(`Scanned ${res.scanned} file(s), found ${res.threats_count} threat(s)`);
        loadThreatsAndQuarantine();
        fetchActivities();
      });
    } catch (err) { showToast(err.message, true); }
  });

  document.getElementById('btn-test-eicar').addEventListener('click', async (e) => {
    setWorkDockOpen(true);
    await withButtonBusy(e.currentTarget, 'Testing EICAR...', async () => {
      const eicar = 'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*';
      const res = await api('/api/scan/content', { method: 'POST', body: JSON.stringify({ filename: 'eicar.com', content: eicar }) });
      const box = document.getElementById('scan-result-box');
      box.style.display = 'block';
      box.textContent = JSON.stringify(res, null, 2);
      showToast(res.clean ? 'Missed EICAR!' : `EICAR caught by ${res.findings.length} engine rule(s)!`, res.clean);
      fetchActivities();
    });
  });

  const btnRwHarden = document.getElementById('btn-rw-harden');
  if (btnRwHarden) {
    btnRwHarden.addEventListener('click', async (e) => {
      setWorkDockOpen(true);
      await withButtonBusy(e.currentTarget, 'Deploying...', async () => {
        const res = await api('/api/ransomware/harden-fleet', { method: 'POST' });
        showToast(`Queued max ransomware hardening on ${res.endpoints_queued} endpoint(s)`);
        loadRansomware();
        fetchActivities();
      });
    });
  }
  const btnRwDrill = document.getElementById('btn-rw-drill');
  if (btnRwDrill) {
    btnRwDrill.addEventListener('click', async (e) => {
      setWorkDockOpen(true);
      await withButtonBusy(e.currentTarget, 'Running Drill...', async () => {
        const res = await api('/api/ransomware/simulate', { method: 'POST' });
        const box = document.getElementById('rw-drill-box');
        box.style.display = 'block';
        box.textContent = JSON.stringify(res, null, 2);
        showToast(res.all_layers_passed ? 'All Ransomware Shield layers PASSED!' : 'Drill had failures', !res.all_layers_passed);
        loadRansomware();
        fetchActivities();
      });
    });
  }
  const btnRwPanic = document.getElementById('btn-rw-panic');
  if (btnRwPanic) {
    btnRwPanic.addEventListener('click', async () => {
      if (!confirm('Emergency isolate all AT-RISK endpoints while keeping control-plane access?')) return;
      setWorkDockOpen(true);
      const res = await api('/api/ransomware/emergency-isolate-all', { method: 'POST', body: JSON.stringify({ confirm: true, reason: 'Manual SOC emergency ransomware containment' }) });
      showToast(`Emergency isolated ${res.isolated_count} at-risk endpoint(s)`);
      loadRansomware();
      fetchActivities();
    });
  }

  const btnWsCheck = document.getElementById('btn-ws-check');
  if (btnWsCheck) {
    btnWsCheck.addEventListener('click', async () => {
      const dom = document.getElementById('ws-domain-input').value.trim();
      if (!dom) return showToast('Enter a domain or URL', true);
      try {
        const res = await api('/api/webshield/check', { method: 'POST', body: JSON.stringify({ domain: dom }) });
        const box = document.getElementById('ws-check-result');
        box.style.display = 'block'; box.textContent = JSON.stringify(res, null, 2);
      } catch (e) { showToast(e.message, true); }
    });
  }
  const btnWsBlock = document.getElementById('btn-ws-block');
  if (btnWsBlock) {
    btnWsBlock.addEventListener('click', async (e) => {
      const dom = document.getElementById('ws-domain-input').value.trim();
      const reason = document.getElementById('ws-reason-input').value.trim();
      if (!dom) return showToast('Enter a domain or URL', true);
      setWorkDockOpen(true);
      try {
        await withButtonBusy(e.currentTarget, 'Blocking...', async () => {
          const r = await api('/api/webshield/domains/block', { method: 'POST', body: JSON.stringify({ domain: dom, reason }) });
          showToast(`Blocked ${r.domain} across ${r.dns_sync.length} DNS server(s)`);
          loadWebShield(); fetchActivities();
        });
      } catch (err) { showToast(err.message, true); }
    });
  }
  const btnWsUnblock = document.getElementById('btn-ws-unblock');
  if (btnWsUnblock) {
    btnWsUnblock.addEventListener('click', async (e) => {
      const dom = document.getElementById('ws-domain-input').value.trim();
      const reason = document.getElementById('ws-reason-input').value.trim();
      if (!dom) return showToast('Enter a domain or URL', true);
      setWorkDockOpen(true);
      try {
        await withButtonBusy(e.currentTarget, 'Unblocking...', async () => {
          const r = await api('/api/webshield/domains/unblock', { method: 'POST', body: JSON.stringify({ domain: dom, reason }) });
          showToast(`Unblocked ${r.domain} (safe override active)`);
          loadWebShield(); fetchActivities();
        });
      } catch (err) { showToast(err.message, true); }
    });
  }
  const btnWsScrape = document.getElementById('btn-ws-scrape');
  if (btnWsScrape) {
    btnWsScrape.addEventListener('click', async (e) => {
      setWorkDockOpen(true);
      await withButtonBusy(e.currentTarget, 'Scraping Feeds...', async () => {
        const r = await api('/api/webshield/scrape', { method: 'POST', body: JSON.stringify({ max_per_feed: 400 }) });
        showToast(`Scraped ${r.total_blocked_domains} blocked site(s) (${r.preserved_safe_overrides} safe preserved)`);
        loadWebShield(); fetchActivities();
      });
    });
  }
  const btnWsSync = document.getElementById('btn-ws-sync-dns');
  if (btnWsSync) {
    btnWsSync.addEventListener('click', async (e) => {
      setWorkDockOpen(true);
      await withButtonBusy(e.currentTarget, 'Syncing DNS...', async () => {
        const r = await api('/api/webshield/dns/sync', { method: 'POST' });
        showToast(`Synced ${r.results.length} DNS server(s)`);
        loadWebShield(); fetchActivities();
      });
    });
  }
  const btnWsFilter = document.getElementById('btn-ws-filter');
  if (btnWsFilter) btnWsFilter.addEventListener('click', loadWebShield);
  const wsDnsForm = document.getElementById('ws-dns-form');
  if (wsDnsForm) {
    wsDnsForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      await api('/api/webshield/dns', { method: 'POST', body: JSON.stringify({
        name: document.getElementById('dns-name').value.trim(),
        provider: document.getElementById('dns-prov').value,
        url: document.getElementById('dns-url').value.trim(),
        auth_user: document.getElementById('dns-user').value.trim(),
        auth_secret: document.getElementById('dns-secret').value,
      }) });
      wsDnsForm.reset(); showToast('DNS connector saved'); loadWebShield();
    });
  }
  const wsFeedForm = document.getElementById('ws-feed-form');
  if (wsFeedForm) {
    wsFeedForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      await api('/api/webshield/feeds', { method: 'POST', body: JSON.stringify({
        name: document.getElementById('wf-name').value.trim(),
        fmt: document.getElementById('wf-fmt').value,
        url: document.getElementById('wf-url').value.trim(),
        category: document.getElementById('wf-cat').value.trim() || 'malware',
      }) });
      wsFeedForm.reset(); showToast('Threat feed added'); loadWebShield();
    });
  }

  document.getElementById('btn-sim-suricata').addEventListener('click', async () => {
    await api('/api/ids/suricata/eve', {
      method: 'POST',
      body: JSON.stringify([{
        event_type: 'alert',
        src_ip: '192.168.50.77',
        dest_ip: '192.168.0.9',
        src_port: 51234,
        dest_port: 22,
        proto: 'TCP',
        alert: { signature_id: 2026999, severity: 1, category: 'Attempted Lateral Movement', signature: 'ET POLICY Guest VLAN SSH Probe to Management Gateway' },
      }]),
    });
    showToast('Suricata EVE alert ingested');
    loadIDS();
  });

  document.getElementById('btn-block-ip').addEventListener('click', async () => {
    const ip = document.getElementById('block-ip-input').value.trim();
    const reason = document.getElementById('block-ip-reason').value.trim();
    if (!ip) return;
    try {
      await api('/api/blocked-ips', { method: 'POST', body: JSON.stringify({ ip_address: ip, reason }) });
      document.getElementById('block-ip-input').value = '';
      showToast(`Blocked ${ip}`);
      loadIDS();
    } catch (e) { showToast(e.message, true); }
  });

  document.getElementById('vlan-select-all').addEventListener('change', (e) => {
    document.querySelectorAll('.vlan-chk').forEach(c => { c.checked = e.target.checked; });
  });

  document.getElementById('btn-scan-all-vlans').addEventListener('click', async (e) => {
    const checked = Array.from(document.querySelectorAll('.vlan-chk:checked')).map(c => c.value);
    const profile = document.getElementById('scan-profile').value;
    const relayId = (document.getElementById('scan-relay-target') || {}).value || '';
    setWorkDockOpen(true);
    try {
      await withButtonBusy(e.currentTarget, 'Starting Scan...', async () => {
        const res = await api('/api/vlans/scan', { method: 'POST', body: JSON.stringify({ vlan_ids: checked, scan_profile: profile, relay_id: relayId }) });
        document.getElementById('vlan-scan-progress-wrap').style.display = 'block';
        document.getElementById('vlan-scan-label').textContent = relayId ? `Queued job ${res.job_id} for Private Relay Sensor...` : `Queued scan across ${res.targets || 1} VLAN(s)...`;
        showToast(relayId ? 'Scan queued for Private LAN Relay' : 'Cross-VLAN scan started');
        fetchActivities();
      });
    } catch (err) { showToast(err.message, true); }
  });

  document.getElementById('btn-scan-custom').addEventListener('click', async (e) => {
    const cidr = document.getElementById('custom-cidr').value.trim();
    const relayId = (document.getElementById('scan-relay-target') || {}).value || '';
    if (!cidr) return showToast('Enter a CIDR', true);
    setWorkDockOpen(true);
    try {
      await withButtonBusy(e.currentTarget, 'Scanning CIDR...', async () => {
        const res = await api('/api/vlans/scan', { method: 'POST', body: JSON.stringify({ custom_cidr: cidr, scan_profile: document.getElementById('scan-profile').value, relay_id: relayId }) });
        showToast(`Scan ${res.status}: ${res.hosts_found ?? 0} hosts found`);
        loadVlansAndHosts();
        fetchActivities();
      });
    } catch (err) { showToast(err.message, true); }
  });

  const btnRelay = document.getElementById('btn-gen-relay-cmd');
  if (btnRelay) {
    btnRelay.addEventListener('click', async () => {
      try {
        const tok = await api('/api/enrollment-tokens', { method: 'POST', body: JSON.stringify({ label: 'LAN Relay Sensor', max_uses: 2, ttl_hours: 24 }) });
        const o = window.location.origin;
        document.getElementById('relay-deploy-box').style.display = 'block';
        document.getElementById('relay-cmd-win').textContent = `irm "${o}/api/installers/relay-windows.ps1?token=${tok.token}&site=HQ-LAN" | iex`;
        document.getElementById('relay-cmd-lnx').textContent = `curl -fsSL "${o}/api/installers/relay-linux.sh?token=${tok.token}&site=HQ-LAN" | bash`;
        showToast('Relay enrollment token created');
      } catch (e) { showToast(e.message, true); }
    });
  }

  const tuForm = document.getElementById('team-user-form');
  if (tuForm) {
    tuForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await api('/api/auth/users', { method: 'POST', body: JSON.stringify({
          name: document.getElementById('tu-name').value.trim(),
          email: document.getElementById('tu-email').value.trim(),
          role: document.getElementById('tu-role').value,
          password: document.getElementById('tu-pass').value,
        }) });
        tuForm.reset(); showToast('Team member added'); loadSettings();
      } catch (err) { showToast(err.message, true); }
    });
  }

  const akForm = document.getElementById('apikey-form');
  if (akForm) {
    akForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const res = await api('/api/org/api-keys', { method: 'POST', body: JSON.stringify({
          name: document.getElementById('ak-name').value.trim(),
          scopes: document.getElementById('ak-scope').value.split(','),
        }) });
        const box = document.getElementById('new-apikey-box');
        box.style.display = 'block';
        box.textContent = `Copy now (shown once): ${res.api_key}`;
        akForm.reset(); showToast('API key generated'); loadSettings();
      } catch (err) { showToast(err.message, true); }
    });
  }

  const whForm = document.getElementById('webhook-form');
  if (whForm) {
    whForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const res = await api('/api/org/webhooks', { method: 'POST', body: JSON.stringify({
          name: document.getElementById('wh-name').value.trim(),
          url: document.getElementById('wh-url').value.trim(),
          events: ['threat_detected', 'ids_alert', 'vlan_scan_completed'],
        }) });
        const box = document.getElementById('new-wh-secret');
        box.style.display = 'block';
        box.textContent = `HMAC Secret (shown once): ${res.secret}`;
        whForm.reset(); showToast('Webhook registered'); loadSettings();
      } catch (err) { showToast(err.message, true); }
    });
  }

  document.getElementById('add-vlan-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api('/api/vlans', {
        method: 'POST',
        body: JSON.stringify({
          vlan_tag: Number(document.getElementById('v-tag').value),
          name: document.getElementById('v-name').value.trim(),
          cidr: document.getElementById('v-cidr').value.trim(),
          zone: document.getElementById('v-zone').value,
        }),
      });
      showToast('VLAN added');
      loadVlansAndHosts();
    } catch (err) { showToast(err.message, true); }
  });

  document.getElementById('policy-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    await api('/api/policies', {
      method: 'POST',
      body: JSON.stringify({
        name: document.getElementById('pol-name').value.trim(),
        scan_schedule: document.getElementById('pol-sched').value,
        realtime_protection: document.getElementById('pol-rt').checked,
        ransomware_canary: document.getElementById('pol-canary').checked,
        windows_asr: document.getElementById('pol-asr').checked,
        firewall_enforced: document.getElementById('pol-fw').checked,
        ids_enabled: document.getElementById('pol-ids').checked,
        auto_quarantine: document.getElementById('pol-aq').checked,
        auto_isolate_on_critical: document.getElementById('pol-iso').checked,
      }),
    });
    document.getElementById('pol-name').value = '';
    showToast('Policy created');
    loadPolicies();
  });

  document.getElementById('token-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const tok = await api('/api/enrollment-tokens', {
      method: 'POST',
      body: JSON.stringify({
        label: document.getElementById('tok-label').value.trim(),
        max_uses: Number(document.getElementById('tok-uses').value),
        ttl_hours: Number(document.getElementById('tok-ttl').value),
      }),
    });
    const origin = window.location.origin;
    document.getElementById('new-token-box').style.display = 'block';
    document.getElementById('new-token-val').textContent = tok.token;
    document.getElementById('tok-cmd-uni').textContent = `curl -fsSL "${origin}/api/installers/install.sh?token=${tok.token}" | sh`;
    document.getElementById('tok-cmd-win').textContent = `irm "${origin}/api/installers/windows.ps1?token=${tok.token}" | iex`;
    document.getElementById('tok-cmd-mac').textContent = `curl -fsSL "${origin}/api/installers/macos.sh?token=${tok.token}" | bash`;
    document.getElementById('tok-cmd-lnx').textContent = `curl -fsSL "${origin}/api/installers/linux.sh?token=${tok.token}" | bash`;
    document.getElementById('tok-cmd-bsd').textContent = `fetch -o - "${origin}/api/installers/freebsd.sh?token=${tok.token}" | sh`;
    document.getElementById('tok-cmd-docker').textContent = `curl -fsSL "${origin}/api/installers/docker-agent.sh?token=${tok.token}" | bash`;
    document.getElementById('tok-cmd-k8s').textContent = `kubectl apply -f "${origin}/api/installers/k8s-daemonset.yaml?token=${tok.token}"`;
    document.getElementById('tok-cmd-and').textContent = `curl -fsSL "${origin}/api/installers/android.sh?token=${tok.token}" | sh`;
    document.getElementById('tok-cmd-ios').textContent = `${origin}/api/installers/apple.mobileconfig?token=${tok.token}`;
    showToast('Enrollment token created');
    loadTokens();
  });

  const btnT1 = document.getElementById('btn-run-team1');
  if (btnT1) {
    btnT1.addEventListener('click', async (e) => {
      setWorkDockOpen(true);
      showToast('Team 1 running AST audit + Forge-QA...');
      try {
        await withButtonBusy(e.currentTarget, 'Running Audit + QA...', async () => {
          const res = await api('/api/ai/team1/run', { method: 'POST', body: JSON.stringify({ run_qa: true, test_target: 'tests' }) });
          showToast(`Audit done (${res.audit.hardening_findings} findings) · QA: ${res.qa?.status || 'skipped'}`);
          loadAITeams();
          fetchActivities();
        });
      } catch (err) { showToast(err.message, true); }
    });
  }
  const btnT2 = document.getElementById('btn-run-team2');
  if (btnT2) {
    btnT2.addEventListener('click', async (e) => {
      setWorkDockOpen(true);
      showToast('Team 2 scraping CISA KEV, OSV.dev & Abuse.ch...');
      try {
        await withButtonBusy(e.currentTarget, 'Scraping Live CVEs...', async () => {
          const res = await api('/api/ai/team2/run', { method: 'POST', body: JSON.stringify({ auto_patch: true }) });
          showToast(res.summary || 'Threat-intel scrape completed');
          loadAITeams();
          fetchActivities();
        });
      } catch (err) { showToast(err.message, true); }
    });
  }

  // Live Activity Pill & Dock controls
  const actPill = document.getElementById('activity-pill');
  if (actPill) {
    actPill.addEventListener('click', () => {
      const dock = document.getElementById('work-dock');
      setWorkDockOpen(dock.classList.contains('collapsed'));
      fetchActivities();
    });
  }
  const dockToggle = document.getElementById('work-dock-toggle');
  if (dockToggle) {
    dockToggle.addEventListener('click', (e) => {
      if (e.target && e.target.id === 'btn-clear-work') return;
      const dock = document.getElementById('work-dock');
      setWorkDockOpen(dock.classList.contains('collapsed'));
    });
  }
  const clearBtn = document.getElementById('btn-clear-work');
  if (clearBtn) {
    clearBtn.addEventListener('click', async (e) => {
      e.stopPropagation();
      try {
        await api('/api/activities/completed', { method: 'DELETE' });
        for (const [k, v] of Array.from(activitiesMap.entries())) {
          if (v.status !== 'running') activitiesMap.delete(k);
        }
        renderActivities();
        showToast('Cleared completed activity logs');
      } catch {}
    });
  }
  const relForm = document.getElementById('release-form');
  if (relForm) {
    relForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await api('/api/ai/releases', { method: 'POST', body: JSON.stringify({
          version: document.getElementById('rel-ver').value.trim(),
          channel: document.getElementById('rel-chan').value,
          changelog: document.getElementById('rel-log').value.trim(),
        }) });
        relForm.reset(); showToast('Release published'); loadAITeams();
      } catch (err) { showToast(err.message, true); }
    });
  }

  document.getElementById('pw-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api('/api/auth/password', {
        method: 'POST',
        body: JSON.stringify({
          current_password: document.getElementById('pw-cur').value,
          new_password: document.getElementById('pw-new').value,
        }),
      });
      document.getElementById('pw-form').reset();
      showToast('Password updated successfully');
    } catch (err) { showToast(err.message, true); }
  });
}

function onAuthed(user) {
  currentUser = user;
  document.getElementById('user-org').textContent = user.org_name;
  document.getElementById('user-email').textContent = `${user.email} (${user.role})`;
  hideAuthGate();
  connectWS();
  fetchActivities();
  loadCurrentView();
}

function initTooltips() {
  const tipEl = document.getElementById('aegis-tooltip');
  if (!tipEl) return;
  let activeTarget = null;
  let hideTimer = null;

  const autoTipFor = (el) => {
    if (!el || el.nodeType !== 1) return '';
    if (el.dataset && el.dataset.tip) return el.dataset.tip;
    if (el.hasAttribute('title')) {
      const t = el.getAttribute('title');
      if (t) {
        el.dataset.tip = t;
        el.removeAttribute('title');
        return t;
      }
    }
    // Helpful automatic fallback descriptions for common dynamic action buttons
    const txt = (el.textContent || '').trim();
    if (el.tagName === 'BUTTON') {
      if (txt === 'Manage') return 'Open endpoint MDM drawer: telemetry, scans, persistence sweep, and reversible host isolation.';
      if (txt === 'Remediate') return 'Mark this threat resolved after cleanup or containment.';
      if (txt === 'FP') return 'Mark as False Positive so it no longer penalizes your Security Fabric Score.';
      if (txt === 'Restore') return 'Queue an integrity-verified AES-256-GCM restore from quarantine.';
      if (txt === 'Ack') return 'Acknowledge this IDS alert and remove it from the unacknowledged badge count.';
      if (txt === 'Unblock (Safe)') return 'Permanently mark safe (immune to future scrapes) and push an exact allowlist override to Pi-hole/DNS.';
      if (txt === 'Re-Block') return 'Re-enable blocking for this domain across feeds and connected DNS servers.';
      if (txt === 'Test') return 'Test live API connectivity and authentication with this DNS server.';
      if (txt === 'Apply') return 'Apply this AI patch proposal behind backup + py_compile + QA gate (auto-rolls back on error).';
      if (txt === 'Reject') return 'Dismiss this patch proposal without changing code or rules.';
      if (txt === 'Rollout Fleet') return 'Queue SHA-256 verified self_update MDM command on all outdated endpoints.';
      if (txt === 'Revoke') return 'Immediately revoke this credential/token so it can no longer authenticate.';
      if (txt === 'Mark Patched') return 'Record that this vulnerability/CVE has been remediated.';
      if (txt === 'Unblock') return 'Remove this IP address from the active blocked IP list.';
      if (txt === 'ON' || txt === 'OFF') return 'Click to toggle this rule/playbook enabled state immediately.';
    }
    if (el.tagName === 'TH' && txt && txt.length < 32) {
      return `Column: ${txt} — live data scoped strictly to your active organization.`;
    }
    return '';
  };

  const position = (x, y) => {
    const pad = 14;
    const rect = tipEl.getBoundingClientRect();
    let left = x + 14;
    let top = y + 16;
    if (left + rect.width + pad > window.innerWidth) left = Math.max(pad, window.innerWidth - rect.width - pad);
    if (top + rect.height + pad > window.innerHeight) top = Math.max(pad, y - rect.height - 12);
    tipEl.style.left = `${left}px`;
    tipEl.style.top = `${top}px`;
  };

  document.addEventListener('mouseover', (e) => {
    const el = e.target.closest('[data-tip],[title],button,th');
    if (!el) return;
    const text = autoTipFor(el);
    if (!text) return;
    clearTimeout(hideTimer);
    activeTarget = el;
    tipEl.textContent = text;
    tipEl.classList.add('visible');
    position(e.clientX, e.clientY);
  });
  document.addEventListener('mousemove', (e) => {
    if (activeTarget && tipEl.classList.contains('visible')) position(e.clientX, e.clientY);
  });
  document.addEventListener('mouseout', (e) => {
    if (activeTarget && (!e.relatedTarget || !activeTarget.contains(e.relatedTarget))) {
      activeTarget = null;
      hideTimer = setTimeout(() => tipEl.classList.remove('visible'), 60);
    }
  });
  document.addEventListener('scroll', () => tipEl.classList.remove('visible'), true);
}

function initCommandPalette() {
  const backdrop = document.getElementById('cmd-palette');
  const input = document.getElementById('cmd-input');
  const listEl = document.getElementById('cmd-list');
  const openBtn = document.getElementById('btn-cmd-open');
  if (!backdrop || !input || !listEl) return;

  const ITEMS = [
    ...Object.entries(VIEW_TITLES).map(([v, t]) => ({ label: `Go to: ${t}`, hint: 'VIEW', run: () => switchView(v) })),
    { label: 'Action: Add Host / Workstation (MDM Enroll)', hint: 'RUN', run: () => { switchView('endpoints'); setTimeout(() => openAddHostModal(), 80); } },
    { label: 'Action: Run Safe 7-Layer Ransomware Drill', hint: 'RUN', run: () => { switchView('ransomware'); setTimeout(() => document.getElementById('btn-rw-drill')?.click(), 80); } },
    { label: 'Action: Scrape Internet Malicious Websites', hint: 'RUN', run: () => { switchView('webshield'); setTimeout(() => document.getElementById('btn-ws-scrape')?.click(), 80); } },
    { label: 'Action: Sync All Connected DNS Servers (Pi-hole)', hint: 'RUN', run: () => { switchView('webshield'); setTimeout(() => document.getElementById('btn-ws-sync-dns')?.click(), 80); } },
    { label: 'Action: Drive Protection Fabric to 100% (SECOPS + SECADMIN)', hint: 'RUN', run: () => { switchView('secagents'); setTimeout(() => driveFabric100(), 80); } },
    { label: 'Action: Run AI Team 1 Audit + Forge-QA', hint: 'RUN', run: () => { switchView('ai_teams'); setTimeout(() => document.getElementById('btn-run-team1')?.click(), 80); } },
    { label: 'Action: Run Remediation Agent (FixForge)', hint: 'RUN', run: () => { switchView('remediations'); setTimeout(() => runRemediationAgent(false), 80); } },
    { label: 'Action: Deploy Software / Check Intune Compliance', hint: 'RUN', run: () => switchView('software') },
    { label: 'Action: Open Live Unified System Logs', hint: 'LOGS', run: () => switchView('logs') },
    { label: 'Action: Scrape Live CISA KEV / OSV / Abuse.ch CVEs', hint: 'RUN', run: () => { switchView('ai_teams'); setTimeout(() => document.getElementById('btn-run-team2')?.click(), 80); } },
    { label: 'Action: Test EICAR Antivirus Detection', hint: 'RUN', run: () => { switchView('threats'); setTimeout(() => document.getElementById('btn-test-eicar')?.click(), 80); } },
    { label: 'Action: Toggle Live Work Console', hint: 'UI', run: () => setWorkDockOpen(document.getElementById('work-dock').classList.contains('collapsed')) },
    { label: 'Switch Theme: Toggle Dark / Light Mode (Alt+T)', hint: 'THEME', run: () => window.toggleAegisTheme && window.toggleAegisTheme() },
    { label: 'Ask Byte — AI Security Guardian (Alt+A)', hint: 'AI', run: () => window.toggleByteAssistant && window.toggleByteAssistant() },
    { label: 'Help: About ERTech AegisShield (Version & Date)', hint: 'ABOUT', run: () => openAboutModal() },
    { label: 'Open Complete User Guide & Wiki (/wiki)', hint: 'DOCS', run: () => window.open('/wiki', '_blank') },
    { label: 'Open GitHub Releases & All-OS Installers', hint: 'EXT', run: () => window.open('https://github.com/digdast/ertech-aegisshield/releases', '_blank') },
  ];

  let selected = 0;
  let filtered = ITEMS;

  const render = () => {
    const q = input.value.trim().toLowerCase();
    filtered = ITEMS.filter(i => !q || i.label.toLowerCase().includes(q));
    selected = Math.min(selected, Math.max(0, filtered.length - 1));
    listEl.innerHTML = filtered.map((it, idx) =>
      `<div class="cmd-item ${idx === selected ? 'selected' : ''}" data-idx="${idx}"><span>${esc(it.label)}</span><span class="cmd-hint">${esc(it.hint)}</span></div>`
    ).join('') || '<div class="cmd-item" style="color:var(--muted);">No matching view or action.</div>';
    listEl.querySelectorAll('.cmd-item[data-idx]').forEach(el => {
      el.addEventListener('click', () => {
        const it = filtered[Number(el.dataset.idx)];
        close();
        if (it) it.run();
      });
    });
  };

  const open = () => { backdrop.classList.add('open'); input.value = ''; selected = 0; render(); setTimeout(() => input.focus(), 10); };
  const close = () => backdrop.classList.remove('open');

  if (openBtn) openBtn.addEventListener('click', open);
  backdrop.addEventListener('click', (e) => { if (e.target === backdrop) close(); });
  input.addEventListener('input', () => { selected = 0; render(); });
  input.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') close();
    else if (e.key === 'ArrowDown') { e.preventDefault(); selected = Math.min(filtered.length - 1, selected + 1); render(); }
    else if (e.key === 'ArrowUp') { e.preventDefault(); selected = Math.max(0, selected - 1); render(); }
    else if (e.key === 'Enter' && filtered[selected]) { e.preventDefault(); const it = filtered[selected]; close(); it.run(); }
  });
  document.addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
      e.preventDefault();
      backdrop.classList.contains('open') ? close() : open();
    } else if (e.key === '/' && !['INPUT', 'TEXTAREA', 'SELECT'].includes((document.activeElement || {}).tagName)) {
      e.preventDefault();
      open();
    } else if (e.key === 'Escape' && backdrop.classList.contains('open')) {
      close();
    }
  });
}

/* ---------- SECOPS & SECADMIN Autonomous AI Agents ---------- */
window.loadSecAgents = async function (fresh = false) {
  if (fresh) invalidatePrefix('/api/secagents');
  const roleFilter = document.getElementById('sa-act-filter')?.value || '';
  const ov = await api('/api/secagents/overview');
  const m = ov.metrics || {};
  const score = m.fabric_score ?? 0;
  document.getElementById('sa-score-text').textContent = `${score}%`;
  const circ = 339.29;
  const ring = document.getElementById('sa-ring');
  ring.setAttribute('stroke-dashoffset', String(circ * (1 - score / 100)));
  ring.setAttribute('stroke', score >= 95 ? '#22c55e' : (score >= 70 ? '#f59e0b' : '#ef4444'));

  document.getElementById('sa-status-badges').innerHTML = `
    <span class="badge ${m.open_vulnerabilities === 0 ? 'badge-ok' : 'badge-warn'}">Open CVEs: ${esc(m.open_vulnerabilities)}</span>
    <span class="badge ${m.active_threats === 0 ? 'badge-ok' : 'badge-critical'}">Active Threats: ${esc(m.active_threats)}</span>
    <span class="badge ${m.unack_ids === 0 ? 'badge-ok' : 'badge-warn'}">Unack IDS: ${esc(m.unack_ids)}</span>
    <span class="badge badge-info">Brain: ${esc(m.knowledge_count)} lessons</span>
    <span class="badge badge-muted">Applied: ${esc(ov.applied_actions_count)} · Reverted: ${esc(ov.rolled_back_count)}</span>
  `;

  const acts = (ov.actions || []).filter(a => !roleFilter || a.agent_role === roleFilter);
  const tbody = document.getElementById('sa-actions-tbody');
  if (tbody) {
    tbody.innerHTML = acts.length ? acts.map(a => `<tr>
      <td><span class="badge ${a.agent_role === 'SECOPS' ? 'badge-info' : 'badge-ok'}">${esc(a.agent_role)}</span></td>
      <td>
        <strong>${esc(a.title)}</strong>
        <div style="font-size:0.74rem; color:var(--muted);">${esc(a.what_changed)}</div>
        <details style="margin-top:4px;"><summary style="cursor:pointer; font-size:0.7rem; color:var(--dim);">View before / after snapshot</summary><pre class="code-block" style="font-size:0.68rem; max-height:140px; margin-top:4px;">${esc(JSON.stringify({ before: a.before_state, after: a.after_state }, null, 2))}</pre></details>
      </td>
      <td class="mono" style="font-size:0.76rem;">${esc(a.fabric_score_before)}% → <strong>${esc(a.fabric_score_after)}%</strong></td>
      <td><span class="badge badge-${a.status === 'applied' ? 'ok' : (a.status === 'rolled_back' ? 'warn' : 'critical')}">${esc(a.status)}</span></td>
      <td style="font-size:0.73rem; color:var(--muted);">${esc(fmtDate(a.created_at))}</td>
      <td style="display:flex; gap:5px; flex-wrap:wrap;">
        ${a.status === 'applied' ? `<button class="btn btn-sm btn-danger" onclick="rollbackSecAction('${esc(a.id)}')">Rollback</button>` : '<span style="font-size:0.72rem;color:var(--dim);">Reverted</span>'}
      </td>
    </tr>`).join('') : '<tr><td colspan="6" style="text-align:center;color:var(--muted);padding:18px;">No actions yet — click <strong>Drive Protection Fabric to 100%</strong>!</td></tr>';
  }

  const recsEl = document.getElementById('sa-recs-list');
  if (recsEl) {
    const recs = ov.recommendations || [];
    recsEl.innerHTML = recs.length ? recs.map(r => `<div class="feed-item"><span><span class="badge badge-${esc(r.severity)}">${esc(r.severity)}</span> <strong style="margin-left:6px;">${esc(r.title)}</strong><div style="font-size:0.74rem;color:var(--muted);">${esc(r.description)}</div></span><button class="btn btn-sm" onclick="switchView('remediations')">Open</button></div>`).join('') : '<div class="feed-item"><span style="color:var(--accent-text);">All clear — no open recommendations!</span></div>';
  }
  loadSecdastOverview();

  const lForm = document.getElementById('sa-learn-form');
  if (lForm && !lForm.dataset.bound) {
    lForm.dataset.bound = '1';
    lForm.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const topic = document.getElementById('sa-learn-topic').value.trim();
      const domain = document.getElementById('sa-learn-dom').value;
      if (!topic) return;
      try {
        showToast(`/learn teaching SECOPS & SECADMIN: ${topic}...`);
        await api('/api/secagents/learn', { method: 'POST', body: JSON.stringify({ topic, domain, agent_role: 'BOTH', use_ai: true }) });
        document.getElementById('sa-learn-topic').value = '';
        showToast(`Learned '${topic}'!`);
        loadSecAgentsKnowledge();
      } catch (err) { showToast(err.message, true); }
    });
  }
  loadSecAgentsKnowledge();
};

window.runAegisFixer = async function (sendEmail = true, forceEmail = false) {
  setWorkDockOpen(true);
  try {
    showToast('AegisFixer fixing security issues first...');
    const res = await api('/api/alerts/fixer/run', { method: 'POST', body: JSON.stringify({ send_email: sendEmail, force_email: forceEmail }) });
    const em = res.email && res.email.ok ? ` · Resolution email sent!` : ` · Email: ${(res.email && res.email.reason) || 'skipped (zero spam)'}`;
    showToast(`AegisFixer resolved ${res.fixed_count} issue(s) (Fabric ${res.fabric_after}%)${em}`);
    loadSecAgents(true);
  } catch (err) { showToast(err.message, true); }
};

window.loadSecdastOverview = async function () {
  const tbody = document.getElementById('secdast-imp-tbody');
  const badges = document.getElementById('secdast-badges');
  if (!tbody && !badges) return;
  try {
    const sd = await api('/api/secdast/overview');
    const st = sd.stats || {};
    if (badges) {
      badges.innerHTML = `
        <span class="badge badge-ok">Applied: ${esc(st.total_applied)}</span>
        <span class="badge badge-info">Live Rules: ${esc(st.signature_rules_active)}</span>
        <span class="badge badge-muted">Scripts: ${esc(st.scripts_added)}</span>
        <span class="badge badge-ok">GitHub Synced: ${esc(st.github_synced_count)}</span>
      `;
    }
    const ghLink = document.getElementById('secdast-gh-link');
    if (ghLink && sd.github_log_url) ghLink.href = sd.github_log_url;
    if (tbody) {
      const items = sd.improvements || [];
      tbody.innerHTML = items.length ? items.map(it => `<tr>
        <td><span class="badge badge-info">${esc(it.category)}</span></td>
        <td><strong>${esc(it.title)}</strong><div style="font-size:0.73rem;color:var(--muted);">${esc(it.summary)}</div><div style="font-size:0.69rem;color:var(--dim);">${it.source_url ? `<a href="${esc(it.source_url)}" target="_blank">${esc(it.source_name || 'Source')}</a>` : esc(it.source_name)}</div></td>
        <td style="font-size:0.75rem;color:var(--text-soft);">${esc(it.learned_from_agents || 'All Agents')}</td>
        <td style="font-size:0.73rem;">${it.github_synced ? `<a href="${esc(it.github_url || sd.github_log_url)}" target="_blank" class="badge badge-ok">${esc(it.github_commit_sha || 'synced')}</a>` : '<span class="badge badge-muted">local</span>'}</td>
        <td><span class="badge badge-${it.status === 'applied' ? 'ok' : 'warn'}">${esc(it.status)}</span></td>
        <td>${it.status === 'applied' ? `<button class="btn btn-sm btn-danger" onclick="rollbackSecdast('${esc(it.id)}')">Rollback</button>` : '<span style="font-size:0.72rem;color:var(--dim);">Reverted</span>'}</td>
      </tr>`).join('') : '<tr><td colspan="6" style="text-align:center;color:var(--muted);padding:16px;">No SECDAST upgrades yet — click <strong>Run SECDAST &amp; Log to GitHub</strong>!</td></tr>';
    }
  } catch {}
};

window.runSecdastCycle = async function () {
  setWorkDockOpen(true);
  try {
    showToast('SECDAST learning from agents, scraping advisories & applying upgrades...');
    const res = await api('/api/secdast/run', { method: 'POST', body: JSON.stringify({ sync_github: true }) });
    showToast(`SECDAST applied ${res.applied_count} upgrade(s), learned ${res.advisories_learned} advisory(ies)!`);
    invalidatePrefix('/api/secdast', '/api/secagents', '/api/remediations');
    loadSecdastOverview();
    loadSecAgentsKnowledge();
  } catch (err) { showToast(err.message, true); }
};

window.rollbackSecdast = async function (impId) {
  if (!confirm('Roll back this SECDAST upgrade?')) return;
  try {
    await api(`/api/secdast/improvements/${encodeURIComponent(impId)}/rollback`, { method: 'POST' });
    showToast('Rolled back SECDAST improvement');
    invalidatePrefix('/api/secdast', '/api/remediations');
    loadSecdastOverview();
  } catch (err) { showToast(err.message, true); }
};

window.loadSecAgentsKnowledge = async function () {
  const dom = document.getElementById('sa-know-domain')?.value || '';
  const grid = document.getElementById('sa-knowledge-grid');
  if (!grid) return;
  const res = await api(`/api/secagents/knowledge${dom ? `?domain=${encodeURIComponent(dom)}` : ''}`);
  grid.innerHTML = (res.lessons || []).map(l => `
    <div class="glass feature-card">
      <div style="display:flex; justify-content:space-between; align-items:center; gap:6px; margin-bottom:5px;">
        <span class="badge badge-info">${esc(l.domain)}</span>
        <span class="mono" style="font-size:0.68rem; color:var(--dim);">${esc(l.agent_role)} · ${esc(l.confidence)}%</span>
      </div>
      <h4 style="font-size:0.9rem; margin-bottom:4px;">${esc(l.topic)}</h4>
      <p style="font-size:0.78rem; color:var(--muted); margin-bottom:6px;">${esc(l.summary)}</p>
      <div style="font-size:0.72rem; color:var(--dim);"><strong>Steps:</strong> ${(l.playbook_steps || []).slice(0, 3).map(s => esc(s)).join(' · ')}</div>
    </div>
  `).join('') || '<div style="color:var(--muted);">No knowledge entries match filter.</div>';
};

window.runSecAgent = async function (which, autoFix) {
  setWorkDockOpen(true);
  try {
    showToast(`Running ${which.toUpperCase()} (${autoFix ? 'Auto-Fix' : 'Audit'})...`);
    const res = await api(`/api/secagents/${which}/run`, { method: 'POST', body: JSON.stringify({ auto_fix: autoFix }) });
    showToast(res.summary || `${which.toUpperCase()} finished`);
    fetchActivities();
    loadSecAgents(true);
  } catch (err) { showToast(err.message, true); }
};

window.driveFabric100 = async function () {
  setWorkDockOpen(true);
  try {
    showToast('Running SECOPS + SECADMIN to drive Protection Fabric to 100%...');
    const res = await api('/api/secagents/drive-100', { method: 'POST' });
    showToast(res.summary || 'Fabric drive complete!');
    fetchActivities();
    loadSecAgents(true);
  } catch (err) { showToast(err.message, true); }
};

window.rollbackSecAction = async function (actionId) {
  if (!confirm('Roll back this agent fix to its exact prior state?')) return;
  try {
    const res = await api(`/api/secagents/actions/${encodeURIComponent(actionId)}/rollback`, { method: 'POST' });
    showToast(`Rolled back '${res.title}' — Fabric now ${res.fabric_score}%`);
    loadSecAgents(true);
  } catch (err) { showToast(err.message, true); }
};

/* ---------- Remediation Agent & OS Script Repository ---------- */
let cachedScripts = [];
let activeModalScriptId = null;

window.loadRemediations = async function () {
  const osFilter = document.getElementById('scr-filter-os')?.value || '';
  const [recRes, scrRes] = await Promise.all([
    api('/api/recommendations'),
    api(`/api/remediations/scripts${osFilter ? `?target_os=${encodeURIComponent(osFilter)}` : ''}`),
  ]);
  const c = recRes.counts || {};
  const kpi = document.getElementById('rem-kpis');
  if (kpi) {
    kpi.innerHTML = [
      ['Open Issues', c.open || 0, 'Awaiting fix', c.open ? '#fcd34d' : '#86efac'],
      ['Remediating', c.remediating || 0, 'Active on agents', '#7dd3fc'],
      ['Verified Fixed', c.fixed || 0, 'Closed & confirmed', '#86efac'],
      ['Failed Fixes', c.failed || 0, 'Review script output', c.failed ? '#fca5a5' : ''],
      ['Scripts Ready', (scrRes.scripts || []).length, 'SHA-256 verified', ''],
    ].map(([l, v, s, col]) => `<div class="glass kpi-card"><div class="kpi-label">${esc(l)}</div><div class="kpi-val" style="${col ? 'color:' + col : ''}">${esc(v)}</div><div class="kpi-sub">${esc(s)}</div></div>`).join('');
  }

  const rtbody = document.getElementById('recs-tbody');
  if (rtbody) {
    const recs = recRes.recommendations || [];
    rtbody.innerHTML = recs.length ? recs.map(r => `<tr>
      <td><span class="badge badge-${esc(r.severity)}">${esc(r.severity)}</span></td>
      <td><strong>${esc(r.hostname || 'fleet')}</strong><div class="mono" style="font-size:0.7rem;color:var(--dim);">${esc(r.target_os)}</div></td>
      <td><strong>${esc(r.title)}</strong><div style="font-size:0.75rem;color:var(--muted);">${esc(r.description)}</div>${r.last_result?.summary ? `<div style="font-size:0.73rem;color:#86efac;margin-top:3px;">${esc(r.last_result.summary)}</div>` : ''}</td>
      <td class="mono" style="font-size:0.74rem;">${esc(r.fix_action || 'manual')}${r.auto_fixable ? ' <span class="badge badge-ok" style="font-size:0.62rem;">AUTO-SAFE</span>' : ''}</td>
      <td><span class="badge badge-${esc(r.status === 'fixed' ? 'ok' : (r.status === 'remediating' ? 'pending' : (r.status === 'failed' ? 'critical' : 'warn')))}">${esc(r.status)}</span></td>
      <td style="display:flex; gap:5px; flex-wrap:wrap;">
        ${r.endpoint_id && r.status !== 'fixed' && r.status !== 'dismissed' ? `<button class="btn btn-sm btn-primary" onclick="fixRecommendation('${esc(r.id)}')">Fix Now</button>` : ''}
        ${r.status !== 'fixed' ? `<button class="btn btn-sm" onclick="verifyRecommendation('${esc(r.id)}')">Verify</button>` : ''}
        ${r.status === 'open' ? `<button class="btn btn-sm" onclick="dismissRecommendation('${esc(r.id)}')">Dismiss</button>` : ''}
      </td>
    </tr>`).join('') : '<tr><td colspan="6" style="text-align:center;color:var(--muted);padding:20px;">No recommendations yet — click <strong>Run Remediation Agent</strong> to analyze your fleet!</td></tr>';
  }

  cachedScripts = scrRes.scripts || [];
  const stbody = document.getElementById('scripts-tbody');
  if (stbody) {
    stbody.innerHTML = cachedScripts.length ? cachedScripts.map(s => `<tr>
      <td><span class="badge badge-info">${esc(s.target_os)}</span> <span class="mono" style="font-size:0.7rem;color:var(--dim);">${esc(s.shell_type)}</span></td>
      <td><strong>${esc(s.title)}</strong><div style="font-size:0.74rem;color:var(--muted);">${esc(s.description)}</div></td>
      <td class="mono" style="font-size:0.75rem;">${esc(s.category)}</td>
      <td><span class="badge badge-${s.risk_level === 'high' ? 'critical' : (s.risk_level === 'medium' ? 'warn' : 'ok')}">${esc(s.risk_level)}</span></td>
      <td class="mono" style="font-size:0.72rem;color:var(--dim);">${esc(s.source)}</td>
      <td class="mono">${esc(s.run_count || 0)} (${esc(s.success_count || 0)} ok)</td>
      <td style="display:flex; gap:5px; flex-wrap:wrap;">
        <button class="btn btn-sm btn-primary" onclick="openScriptModal('${esc(s.id)}')">View / Deploy</button>
        ${s.source !== 'builtin' ? `<button class="btn btn-sm btn-danger" onclick="deleteCustomScript('${esc(s.id)}')">Delete</button>` : ''}
      </td>
    </tr>`).join('') : '<tr><td colspan="7" style="text-align:center;color:var(--muted);padding:20px;">No scripts match this OS filter.</td></tr>';
  }
};

window.runRemediationAgent = async function (autoSafe = false) {
  setWorkDockOpen(true);
  showToast('Running FixForge Remediation Agent...');
  try {
    const res = await api('/api/remediations/agent/run', { method: 'POST', body: JSON.stringify({ auto_remediate_safe: autoSafe, use_ai: true }) });
    showToast(res.summary || 'Remediation Agent complete');
    fetchActivities();
    if (currentView === 'remediations') loadRemediations();
    if (currentView === 'overview') loadOverviewRecommendations();
  } catch (err) { showToast(err.message, true); }
};

window.fixRecommendation = async function (recId) {
  setWorkDockOpen(true);
  try {
    const res = await api(`/api/recommendations/${encodeURIComponent(recId)}/fix`, { method: 'POST' });
    showToast(`Dispatched '${res.action}' → ${res.hostname}${res.endpoint_online === false ? ' (host offline — queued)' : ''}`, res.endpoint_online === false);
    fetchActivities();
    if (currentView === 'remediations') loadRemediations();
    if (currentView === 'overview') loadOverviewRecommendations();
  } catch (err) { showToast(err.message, true); }
};

window.verifyRecommendation = async function (recId) {
  await api(`/api/recommendations/${encodeURIComponent(recId)}/verify`, { method: 'POST' });
  showToast('Marked verified fixed');
  loadRemediations();
};

window.dismissRecommendation = async function (recId) {
  await api(`/api/recommendations/${encodeURIComponent(recId)}/dismiss`, { method: 'POST' });
  showToast('Recommendation dismissed');
  loadRemediations();
};

window.autoFixAllRecommendations = async function () {
  if (!confirm('Dispatch all safe, auto-fixable open recommendations to enrolled endpoints?')) return;
  setWorkDockOpen(true);
  try {
    const res = await api('/api/recommendations/auto-fix-all', { method: 'POST' });
    showToast(`Auto-fix dispatched ${res.dispatched_count} remediation(s)`);
    fetchActivities();
    loadRemediations();
  } catch (err) { showToast(err.message, true); }
};

async function populateHostSelect(selectId) {
  const sel = document.getElementById(selectId);
  if (!sel) return;
  const { endpoints } = await api('/api/endpoints');
  const prev = sel.value;
  sel.innerHTML = (endpoints || []).map(e => `<option value="${esc(e.id)}">${esc(e.hostname)} (${esc(e.os_type)} · ${e.is_online ? 'online' : 'offline'})</option>`).join('') || '<option value="">No endpoints</option>';
  if (prev && endpoints.some(e => e.id === prev)) sel.value = prev;
}

window.openNewScriptModal = async function () {
  activeModalScriptId = null;
  document.getElementById('scr-modal-title').textContent = 'Generate / Create Remediation Script';
  document.getElementById('scm-title').value = '';
  document.getElementById('scm-desc').value = '';
  document.getElementById('scm-body').value = '';
  document.getElementById('scm-sha').textContent = '';
  document.getElementById('scm-deploy-btn').style.display = 'none';
  await populateHostSelect('scm-deploy-host');
  document.getElementById('script-modal').style.display = 'flex';
};

window.openScriptModal = async function (scriptId) {
  const s = cachedScripts.find(x => x.id === scriptId);
  if (!s) return;
  activeModalScriptId = s.id;
  document.getElementById('scr-modal-title').textContent = s.title;
  document.getElementById('scm-title').value = s.title;
  document.getElementById('scm-os').value = s.target_os === 'all' ? 'linux' : s.target_os;
  document.getElementById('scm-desc').value = s.description || '';
  document.getElementById('scm-risk').value = s.risk_level || 'low';
  document.getElementById('scm-body').value = s.script_body || '';
  document.getElementById('scm-sha').textContent = `SHA-256: ${(s.script_sha256 || '').slice(0, 16)}…`;
  document.getElementById('scm-deploy-btn').style.display = 'inline-flex';
  await populateHostSelect('scm-deploy-host');
  document.getElementById('script-modal').style.display = 'flex';
};

window.generateScriptFromModal = async function () {
  const title = document.getElementById('scm-title').value.trim() || 'OS Security Hardening Audit';
  const target_os = document.getElementById('scm-os').value;
  const issue_description = document.getElementById('scm-desc').value.trim() || title;
  const risk_level = document.getElementById('scm-risk').value;
  try {
    showToast('AI Remediation Agent generating script...');
    const res = await api('/api/remediations/scripts/generate', {
      method: 'POST',
      body: JSON.stringify({ title, target_os, issue_description, risk_level, use_ai: true }),
    });
    const s = res.script;
    activeModalScriptId = s.id;
    document.getElementById('scm-body').value = s.script_body;
    document.getElementById('scm-sha').textContent = `SHA-256: ${(s.script_sha256 || '').slice(0, 16)}… (${s.source})`;
    document.getElementById('scm-deploy-btn').style.display = 'inline-flex';
    showToast(`Generated ${target_os} script!`);
    loadRemediations();
  } catch (err) { showToast(err.message, true); }
};

window.saveScriptFromModal = async function () {
  const target_os = document.getElementById('scm-os').value;
  const shell_type = target_os === 'windows' ? 'powershell' : (target_os === 'freebsd' ? 'sh' : 'bash');
  const payload = {
    title: document.getElementById('scm-title').value.trim(),
    description: document.getElementById('scm-desc').value.trim(),
    target_os,
    shell_type,
    risk_level: document.getElementById('scm-risk').value,
    script_body: document.getElementById('scm-body').value,
  };
  try {
    if (activeModalScriptId) {
      await api(`/api/remediations/scripts/${encodeURIComponent(activeModalScriptId)}`, { method: 'PUT', body: JSON.stringify(payload) });
      showToast('Updated remediation script');
    } else {
      await api('/api/remediations/scripts', { method: 'POST', body: JSON.stringify(payload) });
      showToast('Saved new remediation script');
    }
    document.getElementById('script-modal').style.display = 'none';
    loadRemediations();
  } catch (err) { showToast(err.message, true); }
};

window.deployScriptFromModal = async function () {
  const epId = document.getElementById('scm-deploy-host').value;
  if (!activeModalScriptId || !epId) { showToast('Save script and select a target host', true); return; }
  setWorkDockOpen(true);
  try {
    const res = await api(`/api/remediations/scripts/${encodeURIComponent(activeModalScriptId)}/deploy`, {
      method: 'POST',
      body: JSON.stringify({ endpoint_ids: [epId] }),
    });
    showToast(`Deployed script to ${res.deployed_count} host(s)`);
    document.getElementById('script-modal').style.display = 'none';
    fetchActivities();
    loadRemediations();
  } catch (err) { showToast(err.message, true); }
};

window.deleteCustomScript = async function (sid) {
  if (!confirm('Delete this custom remediation script?')) return;
  await api(`/api/remediations/scripts/${encodeURIComponent(sid)}`, { method: 'DELETE' });
  showToast('Deleted script');
  loadRemediations();
};

/* ---------- Apps, Software Deployment & Intune MDM ---------- */
let cachedIntuneEndpoints = [];
let activeAppsList = [];
let cachedSoftwarePackages = [];

function normalizeHostOs(raw) {
  const s = String(raw || '').toLowerCase();
  if (s.includes('win')) return 'windows';
  if (s.includes('mac') || s.includes('darwin')) return 'macos';
  if (s.includes('bsd')) return 'freebsd';
  return s ? 'linux' : 'unknown';
}

function isPkgCompatibleWithHost(pkg, host) {
  if (!host) return { ok: true, reason: '' };
  const hostOs = normalizeHostOs(host.os_type);
  const pkgOs = normalizeHostOs(pkg.target_os);
  const mgr = String(pkg.manager || '').toLowerCase();
  if (['winget', 'msi_url', 'exe_url'].includes(mgr) && hostOs !== 'windows') {
    return { ok: false, reason: `Requires Windows (${mgr}) — ${host.hostname} runs ${hostOs.toUpperCase()}` };
  }
  if (['apt', 'dnf'].includes(mgr) && hostOs !== 'linux') {
    return { ok: false, reason: `Requires Linux (${mgr}) — ${host.hostname} runs ${hostOs.toUpperCase()}` };
  }
  if (mgr === 'brew' && !['macos', 'linux'].includes(hostOs)) {
    return { ok: false, reason: `Requires macOS/Linux (${mgr}) — ${host.hostname} runs ${hostOs.toUpperCase()}` };
  }
  if (pkgOs !== 'unknown' && hostOs !== 'unknown' && pkgOs !== hostOs) {
    return { ok: false, reason: `Requires ${pkgOs.toUpperCase()} (${mgr}) — ${host.hostname} runs ${hostOs.toUpperCase()}` };
  }
  return { ok: true, reason: '' };
}

window.renderSoftwareCatalog = function () {
  const grid = document.getElementById('sw-catalog-grid');
  if (!grid) return;
  const targetId = document.getElementById('sw-target-host')?.value || '';
  const host = cachedIntuneEndpoints.find(e => e.id === targetId) || null;
  grid.innerHTML = cachedSoftwarePackages.map(p => {
    const compat = isPkgCompatibleWithHost(p, host);
    const osBadgeCls = p.target_os === 'windows' ? 'info' : (p.target_os === 'linux' ? 'ok' : 'muted');
    return `
    <div class="glass feature-card" style="display:flex; flex-direction:column; gap:8px; ${compat.ok ? '' : 'opacity:0.78; border-color:rgba(245,158,11,0.45);'}">
      <div style="display:flex; justify-content:space-between; align-items:center; gap:6px;">
        <span style="font-size:1.05rem;"><strong>${esc(p.name)}</strong></span>
        <span style="display:flex; gap:4px; flex-shrink:0;">
          <span class="badge badge-${osBadgeCls}">${esc(p.target_os)}</span>
          <span class="badge badge-info">${esc(p.manager)}</span>
        </span>
      </div>
      <div style="font-size:0.76rem; color:var(--muted);">${esc(p.description)}</div>
      <div class="mono" style="font-size:0.7rem; color:var(--dim);">${esc(p.package_ref)}</div>
      ${compat.ok ? '' : `<div style="font-size:0.72rem; color:var(--warn-text); background:rgba(245,158,11,0.10); border:1px solid rgba(245,158,11,0.32); border-radius:7px; padding:5px 8px;">${esc(compat.reason)}</div>`}
      <div style="display:flex; gap:6px; margin-top:auto;">
        <button class="btn btn-sm btn-primary" ${compat.ok ? '' : 'disabled'} title="${esc(compat.ok ? 'Silently install on selected host' : compat.reason)}" onclick="deploySoftwareApp('${esc(p.id)}','install')">Install</button>
        <button class="btn btn-sm btn-danger" ${compat.ok ? '' : 'disabled'} title="${esc(compat.ok ? 'Silently uninstall from selected host' : compat.reason)}" onclick="deploySoftwareApp('${esc(p.id)}','uninstall')">Uninstall</button>
      </div>
    </div>`;
  }).join('') || '<div style="color:var(--muted);">No packages match filter.</div>';
};

window.loadSoftwareIntune = async function (fresh = false) {
  if (fresh) invalidatePrefix('/api/intune');
  const osFilter = document.getElementById('sw-filter-os')?.value || '';
  const [ov, pkgsRes, depRes] = await Promise.all([
    api('/api/intune/overview'),
    api(`/api/intune/packages${osFilter ? `?target_os=${encodeURIComponent(osFilter)}` : ''}`),
    api('/api/intune/deployments'),
  ]);
  const cs = ov.compliance_summary || {};
  document.getElementById('intune-kpis').innerHTML = [
    ['Compliant Hosts', cs.compliant || 0, 'BitLocker + AV + FW', cs.compliant ? 'var(--accent-text)' : ''],
    ['Non-Compliant', cs.non_compliant || 0, 'Needs remediation', cs.non_compliant ? 'var(--danger-text)' : 'var(--accent-text)'],
    ['Pending Audit', cs.pending_eval || 0, 'Run Sync Compliance', ''],
    ['App Catalog', ov.packages_count || 0, 'winget / apt / brew', ''],
    ['Apps Deployed', (ov.deployments || {}).installed || 0, 'Verified silent installs', 'var(--accent-text)'],
  ].map(([l, v, s, col]) => `<div class="glass kpi-card"><div class="kpi-label">${esc(l)}</div><div class="kpi-val" style="${col ? 'color:' + col : ''}">${esc(v)}</div><div class="kpi-sub">${esc(s)}</div></div>`).join('');

  cachedIntuneEndpoints = ov.endpoints || [];
  const targetSel = document.getElementById('sw-target-host');
  if (targetSel) {
    const prev = targetSel.value;
    targetSel.innerHTML = cachedIntuneEndpoints.map(e => `<option value="${esc(e.id)}">${esc(e.hostname)} (${esc(e.os_type)})</option>`).join('') || '<option value="">No endpoints</option>';
    if (prev && cachedIntuneEndpoints.some(e => e.id === prev)) targetSel.value = prev;
  }

  document.getElementById('intune-endpoints-tbody').innerHTML = cachedIntuneEndpoints.length ? cachedIntuneEndpoints.map(e => {
    const comp = e.compliance;
    const compHtml = comp
      ? `<span class="badge badge-${comp.compliant ? 'ok' : 'critical'}">${comp.compliant ? 'COMPLIANT' : 'NON-COMPLIANT'} ${esc(comp.compliance_score)}/100</span>`
      : '<span class="badge badge-muted">Pending</span>';
    const updCount = (e.os_updates && e.os_updates.count !== undefined) ? `${e.os_updates.count} pending` : '—';
    return `<tr>
      <td><strong>${esc(e.hostname)}</strong></td>
      <td class="mono" style="font-size:0.78rem;">${esc(e.os_version || e.os_type)}</td>
      <td>${compHtml}</td>
      <td>${e.apps_count ? `<button class="btn btn-sm" onclick="openInstalledAppsModal('${esc(e.id)}')">${esc(e.apps_count)} apps</button>` : '<span style="color:var(--muted);">Not synced</span>'}</td>
      <td class="mono" style="font-size:0.78rem;">${esc(updCount)}</td>
      <td style="display:flex; gap:5px; flex-wrap:wrap;">
        <button class="btn btn-sm btn-primary" onclick="triggerIntuneAction('${esc(e.id)}','compliance')">Sync Compliance</button>
        <button class="btn btn-sm" onclick="triggerIntuneAction('${esc(e.id)}','inventory')">App Inventory</button>
        <button class="btn btn-sm btn-cyan" onclick="triggerIntuneAction('${esc(e.id)}','os-updates')">Check Updates</button>
      </td>
    </tr>`;
  }).join('') : '<tr><td colspan="6" style="text-align:center;color:var(--muted);padding:18px;">No endpoints enrolled yet.</td></tr>';

  cachedSoftwarePackages = pkgsRes.packages || [];
  renderSoftwareCatalog();

  const deps = depRes.deployments || [];
  document.getElementById('sw-deployments-list').innerHTML = deps.length ? deps.map(d => `
    <div class="feed-item" style="flex-direction:column; align-items:stretch; gap:4px;">
      <div style="display:flex; justify-content:space-between; align-items:center;">
        <span><strong>${esc(d.package_name)}</strong> (${esc(d.action)}) → <span class="mono">${esc(d.hostname)}</span></span>
        <span class="badge badge-${d.status === 'installed' || d.status === 'uninstalled' ? 'ok' : (d.status === 'failed' ? 'critical' : 'pending')}">${esc(d.status)}</span>
      </div>
      ${d.output_summary ? `<div style="font-size:0.73rem;color:var(--muted);">${esc(d.output_summary)}</div>` : ''}
    </div>
  `).join('') : '<div class="feed-item" style="color:var(--muted);">No deployments yet.</div>';

  const swForm = document.getElementById('sw-pkg-form');
  if (swForm && !swForm.dataset.bound) {
    swForm.dataset.bound = '1';
    swForm.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        await api('/api/intune/packages', {
          method: 'POST',
          body: JSON.stringify({
            name: document.getElementById('sw-name').value.trim(),
            target_os: document.getElementById('sw-os').value,
            manager: document.getElementById('sw-mgr').value,
            package_ref: document.getElementById('sw-ref').value.trim(),
            category: document.getElementById('sw-cat').value.trim() || 'utility',
          }),
        });
        swForm.reset();
        showToast('Added software package to catalog');
        loadSoftwareIntune(true);
      } catch (err) { showToast(err.message, true); }
    });
  }
};

window.deploySoftwareApp = async function (packageId, action) {
  const epId = document.getElementById('sw-target-host')?.value;
  if (!epId) { showToast('Select a target endpoint first', true); return; }
  const host = cachedIntuneEndpoints.find(e => e.id === epId);
  const pkg = cachedSoftwarePackages.find(p => p.id === packageId);
  if (host && pkg) {
    const compat = isPkgCompatibleWithHost(pkg, host);
    if (!compat.ok) {
      showToast(`Cannot ${action} ${pkg.name}: ${compat.reason}`, true);
      return;
    }
  }
  setWorkDockOpen(true);
  try {
    await api('/api/intune/deploy', { method: 'POST', body: JSON.stringify({ package_id: packageId, action, endpoint_ids: [epId] }) });
    showToast(`Queued silent ${action} command`);
    fetchActivities();
    loadSoftwareIntune(true);
  } catch (err) { showToast(err.message, true); }
};

window.triggerIntuneAction = async function (epId, kind) {
  setWorkDockOpen(true);
  try {
    const opts = kind === 'os-updates' ? { method: 'POST', body: JSON.stringify({ mode: 'check' }) } : { method: 'POST' };
    await api(`/api/intune/endpoints/${encodeURIComponent(epId)}/${kind}`, opts);
    showToast(`Queued Intune ${kind} on endpoint`);
    fetchActivities();
  } catch (err) { showToast(err.message, true); }
};

window.openInstalledAppsModal = function (epId) {
  const ep = cachedIntuneEndpoints.find(e => e.id === epId);
  if (!ep) return;
  activeAppsList = ep.installed_apps || [];
  document.getElementById('apps-modal-title').textContent = `Installed Apps — ${ep.hostname} (${activeAppsList.length})`;
  document.getElementById('apps-modal-search').value = '';
  renderAppsModal(activeAppsList);
  document.getElementById('apps-modal').style.display = 'flex';
};

function renderAppsModal(list) {
  document.getElementById('apps-modal-tbody').innerHTML = list.map(a =>
    `<tr><td><strong>${esc(a.name)}</strong></td><td class="mono">${esc(a.version || '—')}</td><td style="color:var(--muted);">${esc(a.publisher || '—')}</td></tr>`
  ).join('') || '<tr><td colspan="3" style="text-align:center;color:var(--muted);">No apps found.</td></tr>';
}

window.filterAppsModal = function () {
  const q = (document.getElementById('apps-modal-search')?.value || '').trim().toLowerCase();
  renderAppsModal(activeAppsList.filter(a => !q || `${a.name} ${a.publisher}`.toLowerCase().includes(q)));
};

/* ---------- Live Unified System Logs ---------- */
function formatLogLineHtml(l) {
  const lvlClass = l.level === 'critical' || l.level === 'error' ? 'log-error' : (l.level === 'warn' ? 'log-warn' : 'log-info');
  const tsShort = l.ts ? new Date(l.ts).toLocaleTimeString() : '';
  return `<div><span class="log-ts">[${esc(tsShort)}]</span> <span class="badge badge-${l.level === 'critical' || l.level === 'error' ? 'critical' : (l.level === 'warn' ? 'warn' : 'info')}" style="font-size:0.62rem;padding:1px 5px;">${esc(l.level)}</span> <span class="mono" style="color:var(--accent-2);">[${esc(l.category)}]</span> ${l.hostname ? `<strong>${esc(l.hostname)}</strong> ` : ''}<span class="${lvlClass}">${esc(l.message)}</span></div>`;
}

function prependSystemLogLine(entry) {
  const el = document.getElementById('logs-stream');
  if (!el) return;
  const cat = document.getElementById('logs-cat')?.value || '';
  const lvl = document.getElementById('logs-lvl')?.value || '';
  if (cat && entry.category !== cat) return;
  if (lvl && entry.level !== lvl) return;
  el.insertAdjacentHTML('afterbegin', formatLogLineHtml({ ts: entry.created_at, ...entry }));
  while (el.children.length > 250) el.lastElementChild.remove();
}

window.loadSystemLogs = async function () {
  const cat = document.getElementById('logs-cat')?.value || '';
  const lvl = document.getElementById('logs-lvl')?.value || '';
  const q = document.getElementById('logs-search')?.value || '';
  const qs = new URLSearchParams();
  if (cat) qs.set('category', cat);
  if (lvl) qs.set('level', lvl);
  if (q) qs.set('q', q);
  invalidatePrefix('/api/logs');
  const res = await api(`/api/logs?${qs.toString()}`);
  const badgesEl = document.getElementById('logs-summary-badges');
  if (badgesEl) {
    badgesEl.innerHTML = Object.entries(res.categories || {}).map(([k, v]) => `<span class="badge badge-muted">${esc(k)}: ${esc(v)}</span>`).join('');
  }
  const stream = document.getElementById('logs-stream');
  if (stream) {
    stream.innerHTML = (res.logs || []).map(formatLogLineHtml).join('') || '<div style="color:var(--muted);text-align:center;padding:18px;">No logs match these filters.</div>';
  }
};

(async function init() {
  bindEvents();
  initTooltips();
  initCommandPalette();
  try {
    const res = await api('/api/auth/me');
    onAuthed(res.user);
  } catch {
    showAuthGate();
  }
})();
