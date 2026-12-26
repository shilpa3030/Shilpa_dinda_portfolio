// Shared UI helpers: escaping, formatting, icons, badges, toasts, states and sortable tables.
export const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
export const $ = (sel, root = document) => root.querySelector(sel);
export const $$ = (sel, root = document) => [...root.querySelectorAll(sel)];

const P = {
  dashboard: '<rect x="3" y="3" width="7" height="9" rx="1.5"/><rect x="14" y="3" width="7" height="5" rx="1.5"/><rect x="14" y="12" width="7" height="9" rx="1.5"/><rect x="3" y="16" width="7" height="5" rx="1.5"/>',
  upload: '<path d="M12 16V4m0 0-4 4m4-4 4 4"/><path d="M4 16v3a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-3"/>',
  file: '<path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z"/><path d="M14 3v5h5"/>',
  result: '<path d="M12 3 4 6v6c0 5 3.4 8.6 8 9.9 4.6-1.3 8-4.9 8-9.9V6z"/><path d="m9 12 2 2 4-4"/>',
  history: '<path d="M3 12a9 9 0 1 0 3-6.7L3 8"/><path d="M3 3v5h5"/><path d="M12 7v5l3 3"/>',
  radar: '<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="5"/><path d="M12 12 18 6"/><circle cx="12" cy="12" r="1"/>',
  report: '<path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z"/><path d="M14 3v5h5M9 13h6M9 17h6M9 9h2"/>',
  chart: '<path d="M4 20V10M10 20V4M16 20v-7M22 20H2"/>',
  settings: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3h0a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8v0a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z"/>',
  sun: '<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/>',
  moon: '<path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/>',
  menu: '<path d="M4 6h16M4 12h16M4 18h16"/>',
  download: '<path d="M12 4v12m0 0-4-4m4 4 4-4"/><path d="M4 20h16"/>',
  trash: '<path d="M3 6h18M8 6V4h8v2M6 6l1 14h10l1-14"/>',
  search: '<circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/>',
  alert: '<path d="M12 3 2 20h20z"/><path d="M12 10v4M12 17h.01"/>',
  check: '<circle cx="12" cy="12" r="9"/><path d="m8 12 3 3 5-6"/>',
  info: '<circle cx="12" cy="12" r="9"/><path d="M12 11v5M12 8h.01"/>',
  cpu: '<rect x="6" y="6" width="12" height="12" rx="2"/><path d="M9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4"/>',
  bolt: '<path d="M13 2 4 14h7l-1 8 9-12h-7z"/>',
  lock: '<rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>',
  shield: '<path d="M12 3 4 6v6c0 5 3.4 8.6 8 9.9 4.6-1.3 8-4.9 8-9.9V6z"/>',
  clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
  copy: '<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V5a2 2 0 0 1 2-2h10"/>',
  users: '<circle cx="9" cy="8" r="4"/><path d="M2 21a7 7 0 0 1 14 0M16 4a4 4 0 0 1 0 8M22 21a7 7 0 0 0-5-6.7"/>',
  book: '<path d="M4 4h6a3 3 0 0 1 3 3v13a2 2 0 0 0-2-2H4zM20 4h-6a3 3 0 0 0-3 3v13a2 2 0 0 1 2-2h7z"/>',
  grid: '<path d="M3 3h18v18H3zM3 9h18M3 15h18M9 3v18M15 3v18"/>',
};
export const icon = (name, size = 18) =>
  `<svg width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${P[name] || ''}</svg>`;

export const VERDICT = { SAFE: 'Likely Safe', SUSPICIOUS: 'Suspicious', MALICIOUS: 'Likely Malicious' };
export const COLORS = { SAFE: 'var(--safe)', SUSPICIOUS: 'var(--susp)', MALICIOUS: 'var(--mal)' };
export const verdictBadge = (p, lg = false) => `<span class="badge v-${esc(p)}${lg ? ' badge-lg' : ''}">${esc(VERDICT[p] || p)}</span>`;
export const riskColor = s => (s >= 70 ? COLORS.MALICIOUS : s >= 30 ? COLORS.SUSPICIOUS : COLORS.SAFE);
export const riskCell = s => s == null ? '—' :
  `<span class="risk"><span class="risk-bar"><span style="width:${Math.min(100, +s)}%;background:${riskColor(+s)}"></span></span>${(+s).toFixed(0)}</span>`;
export const sevChip = s => `<span class="chip sev-${esc(s)}">${esc(s)}</span>`;

export function fmtBytes(n) {
  if (n == null) return '—';
  const u = ['B', 'KB', 'MB', 'GB']; let i = 0; let v = +n;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return `${v.toFixed(i ? 1 : 0)} ${u[i]}`;
}
export const fmtMs = ms => ms == null ? '—' : ms >= 1000 ? `${(ms / 1000).toFixed(2)} s` : `${Math.round(ms)} ms`;
export const fmtPct = v => v == null ? '—' : `${(v * 100).toFixed(1)}%`;

export function toast(message, type = 'info', ms = 4500) {
  const el = document.createElement('div');
  el.className = `toast ${type}`;
  el.textContent = message;
  document.getElementById('toasts').appendChild(el);
  setTimeout(() => el.remove(), ms);
}

export const loading = (text = 'Loading…') => `<div class="loading" role="status"><span class="spinner"></span>${esc(text)}</div>`;
export const empty = (title, text = '', action = '', ic = 'file') =>
  `<div class="empty">${icon(ic, 40)}<h3>${esc(title)}</h3><p>${esc(text)}</p>${action}</div>`;
export const alertBox = (type, html, ic = { info: 'info', warn: 'alert', error: 'alert', success: 'check' }[type]) =>
  `<div class="alert alert-${type}" role="${type === 'error' ? 'alert' : 'note'}">${icon(ic)}<div>${html}</div></div>`;
export const errorState = (err, retryId = '') =>
  alertBox('error', `<p><b>Something went wrong.</b> ${esc(err.message || err)}</p>${retryId ? `<button class="btn btn-sm" id="${retryId}">Try again</button>` : ''}`);

export function copyButton(text) {
  return `<button class="icon-btn copy" data-copy="${esc(text)}" aria-label="Copy to clipboard" title="Copy">${icon('copy', 15)}</button>`;
}
document.addEventListener('click', e => {
  const btn = e.target.closest('[data-copy]');
  if (!btn) return;
  navigator.clipboard?.writeText(btn.dataset.copy).then(() => toast('Copied to clipboard', 'success', 1800),
    () => toast('Copy failed — select the text manually', 'warn'));
});

/** Sortable, keyboard-accessible table. columns: [{key, label, render?, sortable?, cls?}] */
export function dataTable(container, columns, rows, { onRow, sort = null, onSort = null, emptyHtml = '' } = {}) {
  let state = sort || { key: null, dir: 'desc' };
  const draw = () => {
    let data = rows;
    if (state.key && !onSort) {
      const k = state.key; const m = state.dir === 'asc' ? 1 : -1;
      data = [...rows].sort((a, b) => (a[k] ?? '') > (b[k] ?? '') ? m : (a[k] ?? '') < (b[k] ?? '') ? -m : 0);
    }
    if (!data.length) { container.innerHTML = emptyHtml || empty('No records', 'Nothing matches the current filters.'); return; }
    container.innerHTML = `<div class="table-wrap"><table><thead><tr>${columns.map(c => {
      const aria = state.key === c.key ? (state.dir === 'asc' ? 'ascending' : 'descending') : 'none';
      return `<th class="${c.cls || ''}" aria-sort="${aria}" scope="col">${c.sortable === false ? esc(c.label) : `<button class="sort" data-key="${c.key}">${esc(c.label)}</button>`}</th>`;
    }).join('')}</tr></thead><tbody>${data.map((r, i) =>
      `<tr${onRow ? ` class="row-link" tabindex="0" data-i="${i}"` : ''}>${columns.map(c =>
        `<td class="${c.cls || ''}">${c.render ? c.render(r) : esc(r[c.key])}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`;
    container.querySelectorAll('button.sort').forEach(b => b.addEventListener('click', () => {
      const k = b.dataset.key;
      state = { key: k, dir: state.key === k && state.dir === 'desc' ? 'asc' : 'desc' };
      onSort ? onSort(state) : draw();
    }));
    if (onRow) container.querySelectorAll('tr.row-link').forEach(tr => {
      const go = () => onRow(data[+tr.dataset.i]);
      tr.addEventListener('click', go);
      tr.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); go(); } });
    });
  };
  draw();
}

export const scanColumns = navigate => [
  { key: 'id', label: '#', cls: 'nowrap faint' },
  { key: 'filename', label: 'File', cls: 'file-cell', render: r => `<span title="${esc(r.filename)}">${esc(r.filename)}</span>` },
  { key: 'prediction', label: 'Verdict', render: r => verdictBadge(r.prediction) },
  { key: 'risk_score', label: 'Risk', render: r => riskCell(r.risk_score) },
  { key: 'file_type', label: 'Type', cls: 'nowrap muted' },
  { key: 'file_size', label: 'Size', cls: 'nowrap', render: r => fmtBytes(r.file_size) },
  { key: 'scan_time', label: 'Scanned', cls: 'nowrap muted' },
];
