/* ERTech AegisShield v3.9 — Zero-Dependency Retina Interactive Chart Engine */
'use strict';

(function () {
  const registry = new Map();
  let resizeTimer = null;

  function escHtml(v) {
    return String(v ?? '')
      .replaceAll('&', '&amp;')
      .replaceAll('<', '&lt;')
      .replaceAll('>', '&gt;')
      .replaceAll('"', '&quot;')
      .replaceAll("'", '&#39;');
  }

  function tokens() {
    const cs = getComputedStyle(document.documentElement);
    const isLight = document.documentElement.dataset.theme === 'light';
    return {
      isLight,
      text: cs.getPropertyValue('--text').trim() || (isLight ? '#0f172a' : '#eef2f7'),
      textSoft: cs.getPropertyValue('--text-soft').trim() || (isLight ? '#334155' : '#cbd5e1'),
      muted: cs.getPropertyValue('--muted').trim() || (isLight ? '#475569' : '#94a3b8'),
      dim: cs.getPropertyValue('--dim').trim() || '#64748b',
      grid: isLight ? 'rgba(15, 23, 42, 0.08)' : 'rgba(148, 163, 184, 0.12)',
      gridStrong: isLight ? 'rgba(15, 23, 42, 0.14)' : 'rgba(148, 163, 184, 0.22)',
      surface: isLight ? '#ffffff' : '#0f172a',
      surfaceAlt: isLight ? '#f1f5f9' : '#1e293b',
      emerald: isLight ? '#16a34a' : '#22c55e',
      cyan: isLight ? '#0284c7' : '#38bdf8',
      indigo: isLight ? '#4f46e5' : '#818cf8',
      amber: isLight ? '#d97706' : '#f59e0b',
      orange: isLight ? '#ea580c' : '#fb923c',
      red: isLight ? '#dc2626' : '#ef4444',
      violet: isLight ? '#7c3aed' : '#a78bfa',
      slate: isLight ? '#94a3b8' : '#64748b',
    };
  }

  function hexToRgba(hex, alpha) {
    const h = hex.replace('#', '');
    if (h.length !== 6) return `rgba(34,197,94,${alpha})`;
    const r = parseInt(h.slice(0, 2), 16);
    const g = parseInt(h.slice(2, 4), 16);
    const b = parseInt(h.slice(4, 6), 16);
    return `rgba(${r},${g},${b},${alpha})`;
  }

  function ensureTooltip(host) {
    let tip = host.querySelector('.chart-tooltip');
    if (!tip) {
      tip = document.createElement('div');
      tip.className = 'chart-tooltip';
      host.appendChild(tip);
    }
    return tip;
  }

  function rerenderAll() {
    registry.forEach((fn) => {
      try { fn(); } catch {}
    });
  }

  window.addEventListener('aegis-theme-change', () => setTimeout(rerenderAll, 20));
  window.addEventListener('resize', () => {
    clearTimeout(resizeTimer);
    resizeTimer = setTimeout(rerenderAll, 140);
  });

  /* -----------------------------------------------------------------------
   * 1. Sparkline SVG for Executive KPI Cards
   * ----------------------------------------------------------------------- */
  function sparklineSvg(values, color = '#22c55e', w = 84, h = 28) {
    const arr = Array.isArray(values) && values.length >= 2 ? values.map((v) => Number(v) || 0) : [0, 0, 0, 0, 0, 0];
    const max = Math.max(...arr, 1);
    const min = Math.min(...arr, 0);
    const span = Math.max(max - min, 1);
    const padX = 2;
    const padY = 4;
    const stepX = (w - padX * 2) / (arr.length - 1);
    const pts = arr.map((v, i) => [
      padX + i * stepX,
      h - padY - ((v - min) / span) * (h - padY * 2),
    ]);
    const linePath = pts.map((p, i) => `${i === 0 ? 'M' : 'L'}${p[0].toFixed(1)},${p[1].toFixed(1)}`).join(' ');
    const areaPath = `${linePath} L${pts[pts.length - 1][0].toFixed(1)},${h} L${pts[0][0].toFixed(1)},${h} Z`;
    const id = 'sp_' + Math.random().toString(36).slice(2, 9);
    const end = pts[pts.length - 1];
    return `
      <svg class="kpi-sparkline" width="${w}" height="${h}" viewBox="0 0 ${w} ${h}" aria-hidden="true">
        <defs>
          <linearGradient id="${id}" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stop-color="${color}" stop-opacity="0.32" />
            <stop offset="100%" stop-color="${color}" stop-opacity="0.0" />
          </linearGradient>
        </defs>
        <path d="${areaPath}" fill="url(#${id})" />
        <path d="${linePath}" fill="none" stroke="${color}" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" />
        <circle cx="${end[0].toFixed(1)}" cy="${end[1].toFixed(1)}" r="2.4" fill="${color}" />
      </svg>
    `;
  }

  /* -----------------------------------------------------------------------
   * 2. Multi-Series Smooth Spline Area Timeline (High-DPI Canvas)
   * ----------------------------------------------------------------------- */
  function renderAreaTimeline(el, timeline) {
    if (!el || !timeline) return;
    const hidden = el.__hiddenSeries || new Set();
    el.__hiddenSeries = hidden;
    registry.set(el.id || 'timeline', () => renderAreaTimeline(el, timeline));

    const tk = tokens();
    const labels = timeline.labels || [];
    const series = [
      { key: 'system_events', name: 'Telemetry & Alerts', color: tk.cyan, data: timeline.system_events || [] },
      { key: 'remediations', name: 'MDM & Auto-Fixes', color: tk.emerald, data: timeline.remediations || [] },
      { key: 'ids_waf', name: 'IDS / WAF Blocks', color: tk.amber, data: timeline.ids_waf || [] },
      { key: 'threats', name: 'Threats Detected', color: tk.red, data: timeline.threats || [] },
    ];

    el.innerHTML = `
      <div class="chart-legend">
        ${series.map((s) => `
          <button type="button" class="chart-legend-item ${hidden.has(s.key) ? 'is-off' : ''}" data-skey="${s.key}">
            <span class="chart-legend-dot" style="background:${s.color};"></span>
            <span>${escHtml(s.name)}</span>
            <strong class="mono">${s.data.reduce((a, b) => a + (Number(b) || 0), 0)}</strong>
          </button>
        `).join('')}
      </div>
      <div class="chart-canvas-wrap" style="position:relative; height:242px;">
        <canvas style="width:100%; height:100%; display:block;"></canvas>
      </div>
    `;

    el.querySelectorAll('.chart-legend-item').forEach((btn) => {
      btn.addEventListener('click', () => {
        const k = btn.dataset.skey;
        if (hidden.has(k)) hidden.delete(k);
        else if (hidden.size < series.length - 1) hidden.add(k);
        renderAreaTimeline(el, timeline);
      });
    });

    const wrap = el.querySelector('.chart-canvas-wrap');
    const canvas = wrap.querySelector('canvas');
    const tip = ensureTooltip(wrap);
    const width = Math.max(300, wrap.clientWidth || 640);
    const height = wrap.clientHeight || 242;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    canvas.width = Math.round(width * dpr);
    canvas.height = Math.round(height * dpr);
    const ctx = canvas.getContext('2d');
    ctx.scale(dpr, dpr);

    const active = series.filter((s) => !hidden.has(s.key));
    const pad = { top: 14, right: 18, bottom: 30, left: 38 };
    const cw = width - pad.left - pad.right;
    const ch = height - pad.top - pad.bottom;

    let maxVal = 4;
    active.forEach((s) => s.data.forEach((v) => { if (v > maxVal) maxVal = v; }));
    const niceMax = Math.ceil(maxVal / 4) * 4 || 4;
    const count = Math.max(labels.length, 2);
    const xAt = (i) => pad.left + (i / (count - 1)) * cw;
    const yAt = (v) => pad.top + ch - ((Number(v) || 0) / niceMax) * ch;

    function drawFrame(hoverIdx = -1) {
      ctx.clearRect(0, 0, width, height);

      // Horizontal gridlines & Y labels
      ctx.font = '500 10.5px Inter, -apple-system, sans-serif';
      ctx.textAlign = 'right';
      ctx.textBaseline = 'middle';
      const ySteps = 4;
      for (let i = 0; i <= ySteps; i++) {
        const val = Math.round((niceMax / ySteps) * i);
        const y = yAt(val);
        ctx.strokeStyle = tk.grid;
        ctx.lineWidth = 1;
        ctx.setLineDash(i === 0 ? [] : [3, 4]);
        ctx.beginPath();
        ctx.moveTo(pad.left, y);
        ctx.lineTo(width - pad.right, y);
        ctx.stroke();
        ctx.setLineDash([]);
        ctx.fillStyle = tk.dim;
        ctx.fillText(String(val), pad.left - 8, y);
      }

      // X axis labels
      ctx.textAlign = 'center';
      ctx.textBaseline = 'top';
      const stepLabel = count > 8 ? 2 : 1;
      for (let i = 0; i < labels.length; i += stepLabel) {
        ctx.fillStyle = tk.dim;
        ctx.fillText(labels[i], xAt(i), pad.top + ch + 10);
      }
      if ((labels.length - 1) % stepLabel !== 0 && labels.length > 0) {
        ctx.fillText(labels[labels.length - 1], xAt(labels.length - 1), pad.top + ch + 10);
      }

      // Series splines + gradient area fills
      active.forEach((s) => {
        const pts = labels.map((_, i) => ({ x: xAt(i), y: yAt(s.data[i] || 0) }));
        if (pts.length < 2) return;

        const traceSpline = () => {
          ctx.moveTo(pts[0].x, pts[0].y);
          for (let i = 0; i < pts.length - 1; i++) {
            const p0 = pts[i];
            const p1 = pts[i + 1];
            const cx = (p0.x + p1.x) / 2;
            ctx.bezierCurveTo(cx, p0.y, cx, p1.y, p1.x, p1.y);
          }
        };

        const grad = ctx.createLinearGradient(0, pad.top, 0, pad.top + ch);
        grad.addColorStop(0, hexToRgba(s.color, tk.isLight ? 0.22 : 0.26));
        grad.addColorStop(1, hexToRgba(s.color, 0.01));

        ctx.beginPath();
        traceSpline();
        ctx.lineTo(pts[pts.length - 1].x, pad.top + ch);
        ctx.lineTo(pts[0].x, pad.top + ch);
        ctx.closePath();
        ctx.fillStyle = grad;
        ctx.fill();

        ctx.beginPath();
        traceSpline();
        ctx.strokeStyle = s.color;
        ctx.lineWidth = 2.2;
        ctx.stroke();

        // End dot
        const last = pts[pts.length - 1];
        ctx.beginPath();
        ctx.arc(last.x, last.y, 3.2, 0, Math.PI * 2);
        ctx.fillStyle = s.color;
        ctx.fill();
      });

      // Hover crosshair + dots
      if (hoverIdx >= 0 && hoverIdx < labels.length) {
        const hx = xAt(hoverIdx);
        ctx.strokeStyle = tk.gridStrong;
        ctx.lineWidth = 1;
        ctx.setLineDash([4, 3]);
        ctx.beginPath();
        ctx.moveTo(hx, pad.top);
        ctx.lineTo(hx, pad.top + ch);
        ctx.stroke();
        ctx.setLineDash([]);

        active.forEach((s) => {
          const hy = yAt(s.data[hoverIdx] || 0);
          ctx.beginPath();
          ctx.arc(hx, hy, 5, 0, Math.PI * 2);
          ctx.fillStyle = tk.surface;
          ctx.fill();
          ctx.lineWidth = 2.4;
          ctx.strokeStyle = s.color;
          ctx.stroke();
        });
      }
    }

    drawFrame(-1);

    canvas.onmousemove = (e) => {
      const rect = canvas.getBoundingClientRect();
      const mx = e.clientX - rect.left;
      const ratio = (mx - pad.left) / Math.max(cw, 1);
      const idx = Math.max(0, Math.min(labels.length - 1, Math.round(ratio * (count - 1))));
      drawFrame(idx);

      tip.innerHTML = `
        <div class="chart-tip-title">${escHtml(labels[idx] || '')} UTC</div>
        ${active.map((s) => `
          <div class="chart-tip-row">
            <span><i style="background:${s.color};"></i>${escHtml(s.name)}</span>
            <strong class="mono">${Number(s.data[idx] || 0)}</strong>
          </div>
        `).join('')}
      `;
      tip.style.display = 'block';
      const tipX = Math.min(width - 190, Math.max(8, xAt(idx) + (idx > labels.length * 0.65 ? -185 : 14)));
      tip.style.left = `${tipX}px`;
      tip.style.top = '10px';
    };
    canvas.onmouseleave = () => {
      drawFrame(-1);
      tip.style.display = 'none';
    };
  }

  /* -----------------------------------------------------------------------
   * 3. 7-Pillar Defense Fabric Radar / Spider Chart (Inline SVG)
   * ----------------------------------------------------------------------- */
  function renderRadar7(el, pillars) {
    if (!el || !Array.isArray(pillars) || !pillars.length) return;
    registry.set(el.id || 'radar', () => renderRadar7(el, pillars));

    const tk = tokens();
    const cx = 210;
    const cy = 152;
    const R = 86;
    const n = pillars.length;
    const angle = (i) => -Math.PI / 2 + (i * 2 * Math.PI) / n;
    const pt = (i, pct) => {
      const a = angle(i);
      const r = (pct / 100) * R;
      return [cx + r * Math.cos(a), cy + r * Math.sin(a)];
    };
    const poly = (pct) => pillars.map((_, i) => pt(i, pct).map((v) => v.toFixed(1)).join(',')).join(' ');
    const dataPoly = pillars.map((p, i) => pt(i, Math.max(4, Math.min(100, Number(p.score) || 0))).map((v) => v.toFixed(1)).join(',')).join(' ');
    const avg = Math.round(pillars.reduce((a, p) => a + (Number(p.score) || 0), 0) / n);
    const gid = 'radarGrad_' + (tk.isLight ? 'l' : 'd');

    el.innerHTML = `
      <div class="radar-wrap">
        <svg viewBox="0 0 420 300" class="radar-svg" role="img" aria-label="7-Pillar Defense Fabric Radar Chart">
          <defs>
            <linearGradient id="${gid}" x1="0" y1="0" x2="1" y2="1">
              <stop offset="0%" stop-color="${tk.emerald}" stop-opacity="0.42" />
              <stop offset="100%" stop-color="${tk.cyan}" stop-opacity="0.28" />
            </linearGradient>
          </defs>
          ${[25, 50, 75, 100].map((lvl) => `
            <polygon points="${poly(lvl)}" fill="none" stroke="${lvl === 100 ? tk.gridStrong : tk.grid}" stroke-width="${lvl === 100 ? 1.2 : 1}" stroke-dasharray="${lvl === 100 ? '4,3' : '0'}" />
          `).join('')}
          ${pillars.map((_, i) => {
            const [x, y] = pt(i, 100);
            return `<line x1="${cx}" y1="${cy}" x2="${x.toFixed(1)}" y2="${y.toFixed(1)}" stroke="${tk.grid}" stroke-width="1" />`;
          }).join('')}
          <polygon points="${dataPoly}" fill="url(#${gid})" stroke="${tk.emerald}" stroke-width="2.2" stroke-linejoin="round" />
          ${pillars.map((p, i) => {
            const sc = Math.max(0, Math.min(100, Number(p.score) || 0));
            const [x, y] = pt(i, Math.max(4, sc));
            const [lx, ly] = pt(i, 118);
            const anchor = lx < cx - 14 ? 'end' : (lx > cx + 14 ? 'start' : 'middle');
            const c = sc >= 85 ? tk.emerald : (sc >= 65 ? tk.amber : tk.red);
            return `
              <g class="radar-node">
                <title>${escHtml(p.label)}: ${sc}% (Target 100%)</title>
                <circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="4.5" fill="${tk.surface}" stroke="${c}" stroke-width="2.2" />
                <text x="${lx.toFixed(1)}" y="${(ly - 2).toFixed(1)}" text-anchor="${anchor}" fill="${tk.textSoft}" font-size="10.5" font-weight="600">${escHtml(p.label)}</text>
                <text x="${lx.toFixed(1)}" y="${(ly + 11).toFixed(1)}" text-anchor="${anchor}" fill="${c}" font-size="10" font-weight="700" font-family="JetBrains Mono, monospace">${sc}%</text>
              </g>
            `;
          }).join('')}
          <text x="${cx}" y="${cy - 4}" text-anchor="middle" fill="${tk.text}" font-size="22" font-weight="800" font-family="Inter, sans-serif">${avg}%</text>
          <text x="${cx}" y="${cy + 12}" text-anchor="middle" fill="${tk.dim}" font-size="9" font-weight="700" letter-spacing="0.06em">AVG PILLAR</text>
        </svg>
        <div class="radar-footer">
          <span><i style="background:${tk.emerald};"></i> Live Posture</span>
          <span><i style="border:1.5px dashed ${tk.muted}; background:transparent;"></i> 100% Enterprise Target</span>
        </div>
      </div>
    `;
  }

  /* -----------------------------------------------------------------------
   * 4. Threat & Alert Severity Donut Chart (Inline SVG)
   * ----------------------------------------------------------------------- */
  function renderSeverityDonut(el, donut) {
    if (!el || !donut) return;
    registry.set(el.id || 'donut', () => renderSeverityDonut(el, donut));

    const tk = tokens();
    const segments = [
      { key: 'critical', label: 'Critical', count: Number(donut.critical) || 0, color: tk.red },
      { key: 'high', label: 'High', count: Number(donut.high) || 0, color: tk.orange },
      { key: 'medium', label: 'Medium', count: Number(donut.medium) || 0, color: tk.amber },
      { key: 'low', label: 'Low', count: Number(donut.low) || 0, color: tk.cyan },
      { key: 'mitigated', label: 'Mitigated', count: Number(donut.mitigated) || 0, color: tk.emerald },
    ];
    const total = segments.reduce((a, s) => a + s.count, 0);
    const activeTotal = Number(donut.active_total) || 0;
    const R = 52;
    const C = 2 * Math.PI * R;

    let offset = 0;
    const arcs = total === 0
      ? `<circle cx="70" cy="70" r="${R}" fill="none" stroke="${tk.emerald}" stroke-width="15" stroke-dasharray="${C.toFixed(2)}" />`
      : segments.filter((s) => s.count > 0).map((s) => {
          const frac = s.count / total;
          const len = Math.max(frac * C - 2, 1.5);
          const curOffset = -offset;
          offset += frac * C;
          return `<circle cx="70" cy="70" r="${R}" fill="none" stroke="${s.color}" stroke-width="15" stroke-linecap="butt"
            stroke-dasharray="${len.toFixed(2)} ${C.toFixed(2)}" stroke-dashoffset="${curOffset.toFixed(2)}"
            transform="rotate(-90 70 70)"><title>${escHtml(s.label)}: ${s.count} (${Math.round(frac * 100)}%)</title></circle>`;
        }).join('');

    el.innerHTML = `
      <div class="donut-layout">
        <svg viewBox="0 0 140 140" class="donut-svg" role="img" aria-label="Threat Severity Breakdown Donut Chart">
          <circle cx="70" cy="70" r="${R}" fill="none" stroke="${tk.grid}" stroke-width="15" />
          ${arcs}
          <text x="70" y="66" text-anchor="middle" fill="${tk.text}" font-size="24" font-weight="800">${total === 0 ? '0' : activeTotal}</text>
          <text x="70" y="83" text-anchor="middle" fill="${tk.dim}" font-size="9.5" font-weight="700" letter-spacing="0.06em">${activeTotal === 0 ? 'ACTIVE · CLEAR' : 'ACTIVE OPEN'}</text>
        </svg>
        <div class="donut-legend">
          ${segments.map((s) => {
            const pct = total ? Math.round((s.count / total) * 100) : (s.key === 'mitigated' ? 100 : 0);
            return `
              <div class="donut-legend-row">
                <span class="donut-legend-left"><i style="background:${s.color};"></i>${escHtml(s.label)}</span>
                <span class="donut-legend-right mono"><strong>${s.count}</strong> <span style="color:var(--dim);">${pct}%</span></span>
              </div>
            `;
          }).join('')}
        </div>
      </div>
    `;
  }

  /* -----------------------------------------------------------------------
   * 5. Protection Modules Horizontal Bar Chart
   * ----------------------------------------------------------------------- */
  function renderModuleBars(el, modules) {
    if (!el || !Array.isArray(modules)) return;
    registry.set(el.id || 'modules', () => renderModuleBars(el, modules));
    const tk = tokens();
    const colorMap = { ok: tk.emerald, info: tk.cyan, warn: tk.amber, danger: tk.red };

    el.innerHTML = `<div class="mod-bars-list">
      ${modules.map((m) => {
        const sc = Math.max(0, Math.min(100, Number(m.score) || 0));
        const col = colorMap[m.tone] || tk.emerald;
        return `
          <div class="mod-bar-row">
            <div class="mod-bar-top">
              <div>
                <div class="mod-bar-label">${escHtml(m.label)}</div>
                <div class="mod-bar-detail">${escHtml(m.detail || '')}</div>
              </div>
              <span class="mod-bar-val mono" style="color:${col};">${sc}%</span>
            </div>
            <div class="mod-bar-track">
              <div class="mod-bar-fill" style="width:${sc}%; background:${col};"></div>
            </div>
          </div>
        `;
      }).join('')}
    </div>`;
  }

  /* -----------------------------------------------------------------------
   * 6. Fleet OS Distribution & Live Resource Telemetry Card
   * ----------------------------------------------------------------------- */
  function renderFleetCard(el, fleet) {
    if (!el || !fleet) return;
    registry.set(el.id || 'fleet', () => renderFleetCard(el, fleet));
    const tk = tokens();
    const os = fleet.os_counts || {};
    const st = fleet.status_counts || {};
    const res = fleet.resources || {};
    const total = Number(fleet.total) || 0;
    const osList = [
      { key: 'windows', label: 'Windows', count: Number(os.windows) || 0, color: tk.cyan },
      { key: 'linux', label: 'Linux', count: Number(os.linux) || 0, color: tk.emerald },
      { key: 'macos', label: 'macOS', count: Number(os.macos) || 0, color: tk.violet },
      { key: 'freebsd', label: 'FreeBSD', count: Number(os.freebsd) || 0, color: tk.amber },
      { key: 'other', label: 'Other', count: Number(os.other) || 0, color: tk.slate },
    ];
    const osTotal = osList.reduce((a, x) => a + x.count, 0) || 1;

    const gauges = [
      { label: 'CPU', val: Number(res.cpu_pct) || 0, color: (res.cpu_pct || 0) > 80 ? tk.red : tk.cyan },
      { label: 'RAM', val: Number(res.memory_pct) || 0, color: (res.memory_pct || 0) > 85 ? tk.amber : tk.emerald },
      { label: 'Disk', val: Number(res.disk_pct) || 0, color: (res.disk_pct || 0) > 88 ? tk.red : tk.violet },
    ];

    el.innerHTML = `
      <div class="fleet-card-inner">
        <div class="fleet-status-row">
          <div class="fleet-stat"><span class="fleet-stat-val mono" style="color:${tk.emerald};">${st.online || 0}</span><span class="fleet-stat-lbl">Online</span></div>
          <div class="fleet-stat"><span class="fleet-stat-val mono" style="color:${tk.muted};">${st.offline || 0}</span><span class="fleet-stat-lbl">Offline</span></div>
          <div class="fleet-stat"><span class="fleet-stat-val mono" style="color:${tk.amber};">${st.at_risk || 0}</span><span class="fleet-stat-lbl">At Risk</span></div>
          <div class="fleet-stat"><span class="fleet-stat-val mono" style="color:${tk.red};">${st.isolated || 0}</span><span class="fleet-stat-lbl">Isolated</span></div>
        </div>
        <div class="fleet-section-lbl">Operating System Mix <span class="mono" style="color:var(--dim);">(${total} enrolled)</span></div>
        <div class="fleet-os-bar">
          ${total === 0
            ? `<div style="width:100%; background:${tk.gridStrong};"></div>`
            : osList.filter((o) => o.count > 0).map((o) => `<div style="width:${(o.count / osTotal) * 100}%; background:${o.color};" title="${escHtml(o.label)}: ${o.count}"></div>`).join('')}
        </div>
        <div class="fleet-os-pills">
          ${osList.filter((o) => o.count > 0 || ['windows', 'linux', 'macos'].includes(o.key)).map((o) => `
            <span class="fleet-os-pill"><i style="background:${o.color};"></i>${escHtml(o.label)} <strong class="mono">${o.count}</strong></span>
          `).join('')}
        </div>
        <div class="fleet-section-lbl" style="margin-top:12px;">Live Resource Avg <span class="mono" style="color:var(--dim);">(${res.sampled_hosts || 0} active host${(res.sampled_hosts || 0) === 1 ? '' : 's'})</span></div>
        <div class="fleet-res-grid">
          ${gauges.map((g) => `
            <div class="fleet-res-item">
              <div class="fleet-res-top"><span>${g.label}</span><strong class="mono" style="color:${g.color};">${g.val.toFixed(0)}%</strong></div>
              <div class="mod-bar-track"><div class="mod-bar-fill" style="width:${Math.min(100, g.val)}%; background:${g.color};"></div></div>
            </div>
          `).join('')}
        </div>
      </div>
    `;
  }

  /* -----------------------------------------------------------------------
   * 7. Cross-VLAN Exposure & Risk Grouped Bar Chart (High-DPI Canvas)
   * ----------------------------------------------------------------------- */
  function renderVlanExposure(el, vlans) {
    if (!el) return;
    registry.set(el.id || 'vlan', () => renderVlanExposure(el, vlans));

    if (!Array.isArray(vlans) || !vlans.length) {
      el.innerHTML = `<div class="chart-empty">No VLAN segments configured yet. <button class="btn btn-sm btn-primary" onclick="switchView('vlans')" style="margin-left:8px;">Configure VLANs</button></div>`;
      return;
    }

    const tk = tokens();
    el.innerHTML = `
      <div class="chart-legend" style="margin-bottom:6px;">
        <span class="chart-legend-item static"><span class="chart-legend-dot" style="background:${tk.cyan};"></span>Hosts Discovered</span>
        <span class="chart-legend-item static"><span class="chart-legend-dot" style="background:${tk.violet};"></span>Open Ports</span>
        <span class="chart-legend-item static"><span class="chart-legend-dot" style="background:${tk.red};"></span>Risks Found</span>
      </div>
      <div class="chart-canvas-wrap" style="position:relative; height:218px;">
        <canvas style="width:100%; height:100%; display:block;"></canvas>
      </div>
    `;

    const wrap = el.querySelector('.chart-canvas-wrap');
    const canvas = wrap.querySelector('canvas');
    const tip = ensureTooltip(wrap);
    const width = Math.max(300, wrap.clientWidth || 620);
    const height = wrap.clientHeight || 218;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    canvas.width = Math.round(width * dpr);
    canvas.height = Math.round(height * dpr);
    const ctx = canvas.getContext('2d');
    ctx.scale(dpr, dpr);

    const pad = { top: 14, right: 16, bottom: 38, left: 36 };
    const cw = width - pad.left - pad.right;
    const ch = height - pad.top - pad.bottom;

    let maxVal = 4;
    vlans.forEach((v) => {
      maxVal = Math.max(maxVal, v.hosts || 0, v.open_ports || 0, v.risks || 0);
    });
    const niceMax = Math.ceil(maxVal / 4) * 4 || 4;
    const groupW = cw / vlans.length;
    const barW = Math.min(14, Math.max(5, (groupW - 14) / 3));

    function draw(hoverIdx = -1) {
      ctx.clearRect(0, 0, width, height);
      ctx.font = '500 10.5px Inter, -apple-system, sans-serif';
      ctx.textAlign = 'right';
      ctx.textBaseline = 'middle';
      for (let i = 0; i <= 4; i++) {
        const val = Math.round((niceMax / 4) * i);
        const y = pad.top + ch - (val / niceMax) * ch;
        ctx.strokeStyle = tk.grid;
        ctx.setLineDash(i === 0 ? [] : [3, 4]);
        ctx.beginPath();
        ctx.moveTo(pad.left, y);
        ctx.lineTo(width - pad.right, y);
        ctx.stroke();
        ctx.setLineDash([]);
        ctx.fillStyle = tk.dim;
        ctx.fillText(String(val), pad.left - 8, y);
      }

      vlans.forEach((v, idx) => {
        const gx = pad.left + idx * groupW;
        if (idx === hoverIdx) {
          ctx.fillStyle = tk.isLight ? 'rgba(15,23,42,0.04)' : 'rgba(148,163,184,0.07)';
          ctx.fillRect(gx + 2, pad.top, groupW - 4, ch);
        }
        const totalBarsW = barW * 3 + 4;
        const startX = gx + (groupW - totalBarsW) / 2;
        const vals = [
          { val: Number(v.hosts) || 0, col: tk.cyan },
          { val: Number(v.open_ports) || 0, col: tk.violet },
          { val: Number(v.risks) || 0, col: tk.red },
        ];
        vals.forEach((b, bi) => {
          const bh = Math.max(b.val > 0 ? 3 : 0, (b.val / niceMax) * ch);
          const x = startX + bi * (barW + 2);
          const y = pad.top + ch - bh;
          ctx.fillStyle = b.col;
          const r = Math.min(3, barW / 2, bh);
          if (bh > 0) {
            ctx.beginPath();
            ctx.moveTo(x, pad.top + ch);
            ctx.lineTo(x, y + r);
            ctx.quadraticCurveTo(x, y, x + r, y);
            ctx.lineTo(x + barW - r, y);
            ctx.quadraticCurveTo(x + barW, y, x + barW, y + r);
            ctx.lineTo(x + barW, pad.top + ch);
            ctx.closePath();
            ctx.fill();
          }
        });

        ctx.fillStyle = tk.dim;
        ctx.textAlign = 'center';
        ctx.textBaseline = 'top';
        ctx.fillText(`V${v.vlan_tag}`, gx + groupW / 2, pad.top + ch + 9);
      });
    }

    draw(-1);

    canvas.onmousemove = (e) => {
      const rect = canvas.getBoundingClientRect();
      const mx = e.clientX - rect.left;
      const idx = Math.max(0, Math.min(vlans.length - 1, Math.floor((mx - pad.left) / groupW)));
      const v = vlans[idx];
      draw(idx);
      tip.innerHTML = `
        <div class="chart-tip-title">VLAN ${escHtml(v.vlan_tag)} · ${escHtml(v.name)}</div>
        <div class="chart-tip-row"><span><i style="background:${tk.cyan};"></i>Hosts</span><strong class="mono">${v.hosts}</strong></div>
        <div class="chart-tip-row"><span><i style="background:${tk.violet};"></i>Open Ports</span><strong class="mono">${v.open_ports}</strong></div>
        <div class="chart-tip-row"><span><i style="background:${tk.red};"></i>Risks</span><strong class="mono">${v.risks}</strong></div>
        <div style="font-size:0.68rem; color:var(--dim); margin-top:3px;">${escHtml(v.cidr)} · ${escHtml(v.zone)}</div>
      `;
      tip.style.display = 'block';
      const tipX = Math.min(width - 190, Math.max(8, pad.left + idx * groupW + (idx > vlans.length * 0.6 ? -170 : 12)));
      tip.style.left = `${tipX}px`;
      tip.style.top = '8px';
    };
    canvas.onmouseleave = () => {
      draw(-1);
      tip.style.display = 'none';
    };
  }

  window.AegisCharts = {
    sparklineSvg,
    renderAreaTimeline,
    renderRadar7,
    renderSeverityDonut,
    renderModuleBars,
    renderFleetCard,
    renderVlanExposure,
    rerenderAll,
  };
})();
