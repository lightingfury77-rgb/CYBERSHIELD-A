// Responsive interactive SVG charts with hover tooltips

import { escapeHtml } from "./api.js";

const PALETTE = ["#00d5ff", "#647bff", "#a78bfa", "#31d6a3", "#ffb547", "#ff4d5e"];

export function attachChartTooltips(root = document) {
  root.querySelectorAll(".chart-wrap").forEach((wrap) => {
    const tip = wrap.querySelector(".chart-tooltip");
    if (!tip) return;
    wrap.querySelectorAll("[data-tip]").forEach((el) => {
      el.addEventListener("mouseenter", () => {
        tip.textContent = el.getAttribute("data-tip") || "";
        tip.classList.remove("hidden");
      });
      el.addEventListener("mousemove", (ev) => {
        const rect = wrap.getBoundingClientRect();
        tip.style.left = `${Math.min(rect.width - 140, Math.max(8, ev.clientX - rect.left + 12))}px`;
        tip.style.top = `${Math.max(4, ev.clientY - rect.top - 28)}px`;
      });
      el.addEventListener("mouseleave", () => tip.classList.add("hidden"));
    });
  });
}

export function renderHorizontalBarChart(items, { valueKey = "count", labelKey = "label", colorMap = null, emptyText = "No records yet" } = {}) {
  if (!items || !items.length) {
    return `<div class="empty-state">${escapeHtml(emptyText)}</div>`;
  }
  const maxVal = Math.max(1, ...items.map((x) => Number(x[valueKey] || 0)));
  const rowH = 30;
  const h = Math.max(110, items.length * rowH + 16);
  const rows = items.map((item, idx) => {
    const label = String(item[labelKey] || "Unknown");
    const val = Number(item[valueKey] || 0);
    const w = Math.max(6, (val / maxVal) * 205);
    const y = 10 + idx * rowH;
    const fill = (colorMap && colorMap[label]) || PALETTE[idx % PALETTE.length];
    const shortLabel = label.length > 20 ? label.slice(0, 19) + "…" : label;
    return `
      <g class="chart-bar-row" data-tip="${escapeHtml(label)}: ${val}">
        <text x="4" y="${y + 15}" fill="#94A3B8" font-size="11" font-weight="600">${escapeHtml(shortLabel)}</text>
        <rect x="148" y="${y + 2}" width="205" height="16" rx="4" fill="rgba(148,163,184,0.08)"/>
        <rect x="148" y="${y + 2}" width="${w.toFixed(1)}" height="16" rx="4" fill="${fill}" fill-opacity="0.9"/>
        <text x="${(155 + w).toFixed(1)}" y="${y + 14}" fill="#F4F7FC" font-size="11" font-weight="700">${val}</text>
      </g>`;
  }).join("");

  return `
    <div class="chart-wrap">
      <div class="chart-tooltip hidden"></div>
      <svg viewBox="0 0 395 ${h}" width="100%" height="${h}">${rows}</svg>
    </div>`;
}

export function renderAreaTrendChart(series, { xKey = "bucket", yKey = "avg_risk", label = "Risk", emptyText = "No time-series points yet" } = {}) {
  if (!series || !series.length) {
    return `<div class="empty-state">${escapeHtml(emptyText)}</div>`;
  }
  const w = 460;
  const h = 175;
  const padL = 36;
  const padR = 16;
  const padT = 18;
  const padB = 30;
  const innerW = w - padL - padR;
  const innerH = h - padT - padB;
  const vals = series.map((s) => Number(s[yKey] || 0));
  const maxY = Math.max(100, ...vals);

  const pts = series.map((s, idx) => {
    const x = series.length === 1 ? padL + innerW / 2 : padL + (idx / (series.length - 1)) * innerW;
    const y = padT + innerH - (Number(s[yKey] || 0) / maxY) * innerH;
    return { x, y, raw: s };
  });

  const linePath = pts.map((p, i) => `${i === 0 ? "M" : "L"}${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(" ");
  const areaPath = `${linePath} L${pts[pts.length - 1].x.toFixed(1)},${padT + innerH} L${pts[0].x.toFixed(1)},${padT + innerH} Z`;

  const gridLines = [0, 50, 100].map((val) => {
    const y = padT + innerH - (val / maxY) * innerH;
    return `<line x1="${padL}" y1="${y}" x2="${w - padR}" y2="${y}" stroke="rgba(148,163,184,0.12)" stroke-dasharray="3 3"/>
            <text x="4" y="${y + 4}" fill="#94A3B8" font-size="10">${val}</text>`;
  }).join("");

  const dots = pts.map((p) => `
    <circle cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="4.5" fill="#00d5ff" stroke="#080d18" stroke-width="2"
      data-tip="${escapeHtml(p.raw[xKey])} | ${label}: ${p.raw[yKey]} (${p.raw.incidents || 1} inc)"/>
  `).join("");

  return `
    <div class="chart-wrap">
      <div class="chart-tooltip hidden"></div>
      <svg viewBox="0 0 ${w} ${h}" width="100%" height="${h}">
        <defs>
          <linearGradient id="areaGrad" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stop-color="#00d5ff" stop-opacity="0.32"/>
            <stop offset="100%" stop-color="#00d5ff" stop-opacity="0.0"/>
          </linearGradient>
        </defs>
        ${gridLines}
        ${series.length > 1 ? `<path d="${areaPath}" fill="url(#areaGrad)"/><path d="${linePath}" fill="none" stroke="#00d5ff" stroke-width="2.4"/>` : ""}
        ${dots}
        <text x="${padL}" y="${h - 8}" fill="#94A3B8" font-size="10">${escapeHtml(String(series[0][xKey]).slice(5))}</text>
        <text x="${w - padR}" y="${h - 8}" text-anchor="end" fill="#94A3B8" font-size="10">${escapeHtml(String(series[series.length - 1][xKey]).slice(5))}</text>
      </svg>
    </div>`;
}

export function renderDonutChart(items, { colorMap = null, emptyText = "No data" } = {}) {
  const nonZero = (items || []).filter((i) => Number(i.count || 0) > 0);
  if (!nonZero.length) {
    return `<div class="empty-state">${escapeHtml(emptyText)}</div>`;
  }
  const total = nonZero.reduce((acc, i) => acc + Number(i.count || 0), 0);
  const r = 46;
  const c = 2 * Math.PI * r;
  let offset = 0;

  const segments = nonZero.map((item, idx) => {
    const pct = Number(item.count) / total;
    const len = pct * c;
    const color = (colorMap && colorMap[item.label]) || PALETTE[idx % PALETTE.length];
    const seg = `
      <circle cx="66" cy="66" r="${r}" fill="none" stroke="${color}" stroke-width="14"
        stroke-dasharray="${len.toFixed(2)} ${(c - len).toFixed(2)}"
        stroke-dashoffset="${(-offset).toFixed(2)}"
        transform="rotate(-90 66 66)"
        data-tip="${escapeHtml(item.label)}: ${item.count} (${Math.round(pct * 100)}%)"/>`;
    offset += len;
    return seg;
  }).join("");

  const legend = nonZero.map((item, idx) => {
    const color = (colorMap && colorMap[item.label]) || PALETTE[idx % PALETTE.length];
    return `<div style="display:flex;align-items:center;justify-content:space-between;gap:8px;font-size:12px;margin-bottom:5px;">
      <span style="display:inline-flex;align-items:center;gap:6px;"><span style="width:9px;height:9px;border-radius:2px;background:${color};"></span>${escapeHtml(item.label)}</span>
      <strong>${item.count}</strong>
    </div>`;
  }).join("");

  return `
    <div class="chart-wrap" style="display:flex;align-items:center;gap:18px;flex-wrap:wrap;">
      <div class="chart-tooltip hidden"></div>
      <svg width="132" height="132" viewBox="0 0 132 132">
        <circle cx="66" cy="66" r="${r}" fill="none" stroke="rgba(148,163,184,0.12)" stroke-width="14"/>
        ${segments}
        <text x="66" y="63" text-anchor="middle" fill="#F4F7FC" font-size="20" font-weight="800">${total}</text>
        <text x="66" y="79" text-anchor="middle" fill="#94A3B8" font-size="9" font-weight="700">TOTAL</text>
      </svg>
      <div style="flex:1;min-width:140px;">${legend}</div>
    </div>`;
}

export function renderRiskGauge(score, severity) {
  const s = Math.max(0, Math.min(100, Number(score || 0)));
  const color = severity === "CRITICAL" ? "#ff4d5e" : severity === "HIGH" ? "#ffb547" : severity === "MEDIUM" ? "#647bff" : "#31d6a3";
  const r = 34;
  const c = 2 * Math.PI * r;
  const offset = c * (1 - s / 100);
  return `
    <svg width="88" height="88" viewBox="0 0 88 88" aria-label="Risk Gauge">
      <circle cx="44" cy="44" r="${r}" fill="none" stroke="rgba(148,163,184,0.14)" stroke-width="8"/>
      <circle cx="44" cy="44" r="${r}" fill="none" stroke="${color}" stroke-width="8"
        stroke-dasharray="${c.toFixed(1)}" stroke-dashoffset="${offset.toFixed(1)}"
        stroke-linecap="round" transform="rotate(-90 44 44)"/>
      <text x="44" y="43" text-anchor="middle" fill="#F4F7FC" font-size="18" font-weight="800">${s}</text>
      <text x="44" y="57" text-anchor="middle" fill="#94A3B8" font-size="9" font-weight="700">RISK</text>
    </svg>`;
}
