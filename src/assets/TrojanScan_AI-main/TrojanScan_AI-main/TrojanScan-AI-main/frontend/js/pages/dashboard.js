import { api } from '../api.js';
import { esc, icon, fmtMs, fmtPct, dataTable, scanColumns, empty, alertBox, COLORS } from '../ui.js';
import { donut, stackedBars, hbars } from '../charts.js';

const KEYS = [
  { key: 'SAFE', label: 'Likely Safe', color: COLORS.SAFE },
  { key: 'SUSPICIOUS', label: 'Suspicious', color: COLORS.SUSPICIOUS },
  { key: 'MALICIOUS', label: 'Likely Malicious', color: COLORS.MALICIOUS },
];

const kpi = (label, value, sub, tone = '', ic = 'shield') =>
  `<div class="card kpi ${tone}"><div class="kpi-label">${icon(ic, 16)}${esc(label)}</div><div class="kpi-value">${esc(value)}</div><div class="kpi-sub">${esc(sub)}</div></div>`;

export async function render(view, ctx) {
  let days = 30;
  const draw = async () => {
    const s = await api(`/stats?days=${days}`);
    if (!ctx.alive()) return;
    const canScan = ['admin', 'analyst'].includes(ctx.user.role);
    const pct = n => (s.total ? `${((n / s.total) * 100).toFixed(1)}% of scans` : 'no scans yet');
    const m = s.model || {};
    view.innerHTML = `
      <div class="page-intro"><div><h2>Welcome, ${esc(ctx.user.username)}</h2>
        <p>Security posture of software assessed by TrojanScan-AI. All figures come from stored scan records.</p></div>
        ${canScan ? `<a class="btn btn-primary" href="#/scan">${icon('upload')} Scan a file</a>` : ''}</div>
      ${m.status !== 'ready' ? alertBox('warn', `<p><b>ML model ${esc(m.status || 'unavailable')}.</b> Scans continue with heuristic analysis only. See <a href="#/model">Model Performance</a>.</p>`)
        : m.synthetic ? alertBox('info', '<p>The bundled ML model is trained on <b>synthetic demonstration data</b>. Its contribution is shown separately in every result and cannot by itself produce a “Likely Malicious” verdict.</p>') : ''}
      <div class="grid grid-4" style="margin-top:16px">
        ${kpi('Total files scanned', s.total, `${s.recent.length ? 'last: ' + s.recent[0].scan_time : 'no scans yet'}`, 't-teal', 'file')}
        ${kpi('Likely safe', s.safe, pct(s.safe), 't-safe', 'check')}
        ${kpi('Suspicious', s.suspicious, pct(s.suspicious), 't-susp', 'alert')}
        ${kpi('Likely malicious', s.malicious, pct(s.malicious), 't-mal', 'shield')}
        ${kpi('High-risk detections', s.high_risk, 'risk score ≥ 70', 't-mal', 'bolt')}
        ${kpi('Average scan duration', fmtMs(s.avg_duration_ms), 'upload to verdict', '', 'clock')}
        ${kpi('Threat-intel matches', s.intel_hits, 'confirmed hash matches', '', 'radar')}
        ${kpi('Model accuracy', m.metrics ? fmtPct(m.metrics.accuracy) : '—', m.status === 'ready' ? `held-out test set${m.synthetic ? ' (synthetic)' : ''}` : 'model not loaded', '', 'chart')}
      </div>
      ${s.total ? `
      <div class="grid grid-2-1" style="margin-top:16px">
        <div class="card"><div class="card-head"><h3 class="section-title">${icon('chart')}Detection trend</h3>
          <label class="small muted">Period <select class="select" id="days" style="width:auto;display:inline-block;margin-left:6px">
            ${[7, 30, 90].map(d => `<option value="${d}" ${d === days ? 'selected' : ''}>Last ${d} days</option>`).join('')}</select></label></div>
          ${stackedBars(s.trend, KEYS)}</div>
        <div class="card"><h3 class="section-title">${icon('radar')}Classification distribution</h3>
          ${donut(KEYS.map(k => ({ label: k.label, value: s[{ SAFE: 'safe', SUSPICIOUS: 'suspicious', MALICIOUS: 'malicious' }[k.key]], color: k.color })), { center: s.total, sub: 'scans' })}</div>
      </div>
      <div class="grid grid-2-1" style="margin-top:16px">
        <div class="card"><div class="card-head"><h3 class="section-title">${icon('history')}Recent scans</h3><a href="#/history" class="small">View all history →</a></div><div id="recent"></div></div>
        <div class="card"><h3 class="section-title">${icon('file')}File types analysed</h3>${hbars(s.formats.map(f => ({ label: f.file_type, value: f.n })))}</div>
      </div>` : `<div class="card" style="margin-top:16px">${empty('No scans yet', 'Upload a Windows executable or script to see detection statistics here.',
        canScan ? `<a class="btn btn-primary" href="#/scan">${icon('upload')} Scan your first file</a>` : '', 'shield')}</div>`}`;
    view.querySelector('#days')?.addEventListener('change', e => { days = +e.target.value; draw(); });
    const recent = view.querySelector('#recent');
    if (recent) dataTable(recent, scanColumns().filter(c => c.key !== 'file_type'), s.recent, { onRow: r => ctx.navigate(`scans/${r.id}`) });
  };
  await draw();
}
