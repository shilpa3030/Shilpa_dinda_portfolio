// Dependency-free SVG charts (work offline in isolated lab networks). Hover tooltips use <title>.
import { esc } from './ui.js';

export function donut(segments, { size = 170, thickness = 26, center = '', sub = '' } = {}) {
  const total = segments.reduce((s, x) => s + x.value, 0);
  const r = (size - thickness) / 2; const c = 2 * Math.PI * r; let offset = 0;
  const arcs = total ? segments.filter(s => s.value > 0).map(s => {
    const len = (s.value / total) * c;
    const el = `<circle class="seg" cx="${size / 2}" cy="${size / 2}" r="${r}" fill="none" stroke="${s.color}" stroke-width="${thickness}"
      stroke-dasharray="${len} ${c - len}" stroke-dashoffset="${-offset}" transform="rotate(-90 ${size / 2} ${size / 2})">
      <title>${esc(s.label)}: ${s.value} (${((s.value / total) * 100).toFixed(1)}%)</title></circle>`;
    offset += len; return el;
  }).join('') : `<circle cx="${size / 2}" cy="${size / 2}" r="${r}" fill="none" stroke="var(--border)" stroke-width="${thickness}"/>`;
  const svg = `<svg class="chart" width="${size}" height="${size}" viewBox="0 0 ${size} ${size}" role="img" aria-label="${esc(segments.map(s => `${s.label} ${s.value}`).join(', '))}">
    ${arcs}<text x="50%" y="48%" text-anchor="middle" style="font-size:22px;font-weight:700;fill:var(--text)">${esc(center)}</text>
    <text x="50%" y="62%" text-anchor="middle">${esc(sub)}</text></svg>`;
  return `<div class="donut-wrap">${svg}${legend(segments.map(s => ({ ...s, label: `${s.label} (${s.value})` })))}</div>`;
}

export function legend(items) {
  return `<div class="legend">${items.map(i => `<span><i style="background:${i.color}"></i>${esc(i.label)}</span>`).join('')}</div>`;
}

/** Stacked bars over time. rows: [{date, KEY: n...}], keys: [{key,label,color}] */
export function stackedBars(rows, keys, { height = 200 } = {}) {
  const W = Math.max(rows.length * 22, 320); const pad = { l: 28, r: 6, t: 10, b: 24 };
  const max = Math.max(1, ...rows.map(r => keys.reduce((s, k) => s + (r[k.key] || 0), 0)));
  const ih = height - pad.t - pad.b; const bw = (W - pad.l - pad.r) / rows.length;
  const ticks = [0, Math.ceil(max / 2), max];
  const grid = ticks.map(t => { const y = pad.t + ih - (t / max) * ih;
    return `<line class="gridline" x1="${pad.l}" x2="${W - pad.r}" y1="${y}" y2="${y}"/><text x="${pad.l - 6}" y="${y + 3}" text-anchor="end">${t}</text>`; }).join('');
  const every = Math.ceil(rows.length / 8);
  const bars = rows.map((r, i) => {
    let y = pad.t + ih; const x = pad.l + i * bw + bw * 0.15; const w = bw * 0.7;
    const total = keys.reduce((s, k) => s + (r[k.key] || 0), 0);
    const parts = keys.map(k => { const v = r[k.key] || 0; if (!v) return ''; const h = (v / max) * ih; y -= h;
      return `<rect class="bar" x="${x}" y="${y}" width="${w}" height="${h}" rx="2" fill="${k.color}"><title>${esc(r.date)} — ${esc(k.label)}: ${v} (total ${total})</title></rect>`; }).join('');
    const label = i % every === 0 ? `<text x="${x + w / 2}" y="${height - 6}" text-anchor="middle">${esc(r.date.slice(5))}</text>` : '';
    return parts + label;
  }).join('');
  return `<div style="overflow-x:auto"><svg class="chart" viewBox="0 0 ${W} ${height}" preserveAspectRatio="none" style="min-width:${Math.min(W, 640)}px;height:${height}px" role="img" aria-label="Scans per day by classification">${grid}${bars}</svg></div>${legend(keys)}`;
}

export function hbars(items, { max = null, fmt = v => v } = {}) {
  if (!items.length) return '';
  const m = max ?? Math.max(1, ...items.map(i => i.value));
  return `<div class="hbars">${items.map(i => `<div class="hbar-row"><span class="lbl" title="${esc(i.label)}">${esc(i.label)}</span>
    <span class="hbar-track" role="img" aria-label="${esc(i.label)} ${fmt(i.value)}"><span style="width:${(i.value / m) * 100}%;${i.color ? `background:${i.color}` : ''}"></span></span>
    <span class="right">${esc(fmt(i.value))}</span></div>`).join('')}</div>`;
}

export function gauge(score, color, label = 'risk score') {
  const r = 80; const c = Math.PI * r; const v = Math.max(0, Math.min(100, score || 0));
  return `<div class="gauge"><svg width="200" height="120" viewBox="0 0 200 120" role="img" aria-label="Risk score ${v.toFixed(0)} of 100">
    <path d="M20 100 A80 80 0 0 1 180 100" fill="none" stroke="var(--border)" stroke-width="16" stroke-linecap="round"/>
    <path d="M20 100 A80 80 0 0 1 180 100" fill="none" stroke="${color}" stroke-width="16" stroke-linecap="round"
      stroke-dasharray="${(v / 100) * c} ${c}"/></svg>
    <div class="g-val" style="color:${color}">${v.toFixed(0)}</div><div class="g-sub">${esc(label)} / 100</div></div>`;
}
