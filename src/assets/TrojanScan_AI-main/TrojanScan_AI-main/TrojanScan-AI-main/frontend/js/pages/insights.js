import { api } from '../api.js';
import { esc, icon, dataTable, sevChip, verdictBadge, riskCell, empty, alertBox } from '../ui.js';
import { donut, hbars } from '../charts.js';

const SEV_COLORS = { critical: 'var(--mal)', high: '#f97316', medium: 'var(--susp)', low: 'var(--accent)', info: 'var(--accent-2)' };

export async function render(view, ctx) {
  const d = await api('/insights');
  if (!ctx.alive()) return;
  const hasData = d.top_indicators.length || d.riskiest.length;
  view.innerHTML = `
    <div class="page-intro"><div><h2>Threat intelligence & detection insights</h2>
      <p>What the detection engine is finding across all stored scans, plus the documented rule set behind every indicator.</p></div></div>
    ${alertBox('info', '<p><b>Three kinds of evidence are kept separate:</b> confirmed threat intelligence (hash matches from authorised sources), heuristic findings (static rules below), and machine-learning predictions. Only confirmed intelligence is treated as definitive.</p>')}
    ${hasData ? `
    <div class="grid grid-2" style="margin-top:16px">
      <div class="card"><h3 class="section-title">${icon('alert')}Most frequent indicators</h3><p class="small muted">Number of scans in which each indicator fired.</p>
        ${hbars(d.top_indicators.map(i => ({ label: i.title, value: i.scans, color: SEV_COLORS[i.severity] })))
          || '<p class="muted">No indicators recorded yet.</p>'}</div>
      <div class="card"><h3 class="section-title">${icon('grid')}Threat categories</h3><p class="small muted">Scans with at least one indicator in each category.</p>
        ${hbars(d.categories.map(c => ({ label: c.category, value: c.scans }))) || '<p class="muted">No categories yet.</p>'}</div>
    </div>
    <div class="grid grid-3" style="margin-top:16px">
      <div class="card"><h3 class="section-title">${icon('radar')}Indicator severity</h3>
        ${donut(Object.keys(SEV_COLORS).map(k => ({ label: k, value: d.severities[k] || 0, color: SEV_COLORS[k] })), { center: Object.values(d.severities).reduce((a, b) => a + b, 0), sub: 'indicators' })}</div>
      <div class="card span-2"><h3 class="section-title">${icon('cpu')}Analysis modes</h3><div id="modes"></div></div>
    </div>
    <div class="grid grid-2" style="margin-top:16px">
      <div class="card"><h3 class="section-title">${icon('bolt')}Highest-risk files</h3><div id="riskiest"></div></div>
      <div class="card"><h3 class="section-title">${icon('shield')}Confirmed threat-intel matches</h3><div id="intel"></div></div>
    </div>` : `<div class="card" style="margin-top:16px">${empty('No detection data yet', 'Insights are computed from stored scans. Analyse some files first.', '', 'radar')}</div>`}
    <div class="card" style="margin-top:16px"><div class="card-head"><h3 class="section-title">${icon('book')}Detection rule catalogue (${d.rules.length})</h3>
      <input class="input" id="ruleFilter" placeholder="Filter rules…" style="max-width:260px" aria-label="Filter rules"></div>
      <p class="small muted">Weights are expert heuristics, summed per category and capped (cap shown in brackets) so correlated evidence is not double-counted.</p>
      <div id="rules"></div></div>`;

  const nav = r => ctx.navigate(`scans/${r.id}`);
  if (hasData) {
    dataTable(view.querySelector('#modes'), [
      { key: 'mode', label: 'Mode', render: r => esc({ pe: 'Windows PE (static + ML)', script: 'Script (rules)', text: 'Text (rules)', legacy: 'Earlier scanner' }[r.mode] || r.mode) },
      { key: 'n', label: 'Scans' }, { key: 'avg_risk', label: 'Average risk', render: r => riskCell(r.avg_risk) },
    ], d.modes);
    dataTable(view.querySelector('#riskiest'), [
      { key: 'filename', label: 'File', cls: 'file-cell' }, { key: 'prediction', label: 'Verdict', render: r => verdictBadge(r.prediction) },
      { key: 'risk_score', label: 'Risk', render: r => riskCell(r.risk_score) },
    ], d.riskiest, { onRow: nav });
    dataTable(view.querySelector('#intel'), [
      { key: 'filename', label: 'File', cls: 'file-cell' }, { key: 'sha256', label: 'SHA-256', render: r => `<span class="hash">${esc(r.sha256.slice(0, 16))}…</span>` },
      { key: 'scan_time', label: 'Scanned', cls: 'nowrap muted' },
    ], d.intel_matches, { onRow: nav, emptyHtml: empty('No confirmed matches', 'No scanned hash matched the configured blocklist or external sources.', '', 'check') });
  }
  const drawRules = (q = '') => {
    const ql = q.toLowerCase();
    dataTable(view.querySelector('#rules'), [
      { key: 'title', label: 'Rule' }, { key: 'category', label: 'Category', render: r => `${esc(r.category)} <span class="faint">[${d.category_caps[r.category] ?? '—'}]</span>` },
      { key: 'severity', label: 'Severity', render: r => sevChip(r.severity) }, { key: 'weight', label: 'Weight' },
      { key: 'code', label: 'Code', cls: 'mono faint' },
    ], d.rules.filter(r => !ql || `${r.title} ${r.category} ${r.code}`.toLowerCase().includes(ql)), { sort: { key: 'weight', dir: 'desc' } });
  };
  drawRules();
  view.querySelector('#ruleFilter').addEventListener('input', e => drawRules(e.target.value));
}
