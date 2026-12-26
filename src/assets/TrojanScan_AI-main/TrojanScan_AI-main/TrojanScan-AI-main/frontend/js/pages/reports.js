import { api, apiList, download } from '../api.js';
import { esc, icon, dataTable, verdictBadge, riskCell, toast, loading, errorState, empty, alertBox } from '../ui.js';
import { filterBar, readFilters } from './history.js';

export async function render(view, ctx) {
  const cfg = await api('/config');
  if (!ctx.alive()) return;
  let timer;
  view.innerHTML = `
    <div class="page-intro"><div><h2>Reports & downloadable analysis</h2>
      <p>Download audit-ready reports for change-management and incident records. Reports include the verdict, evidence, model and threat-intel details, recommendations, methodology and limitations — never the file contents.</p></div>
      <button class="btn" id="csv">${icon('download', 16)} Export filtered history (CSV)</button></div>
    ${cfg.pdf_reports ? '' : alertBox('warn', '<p>PDF export is unavailable because the <code>reportlab</code> package is not installed. JSON reports still work.</p>')}
    <div class="grid grid-3" style="margin:16px 0">
      <div class="card"><h3 class="section-title">${icon('report')}PDF report</h3><p class="small muted">Formatted summary for reviewers and auditors, with page footer marking it as laboratory analysis.</p></div>
      <div class="card"><h3 class="section-title">${icon('file')}JSON report</h3><p class="small muted">Complete machine-readable record for SIEM, ticketing or archival systems.</p></div>
      <div class="card"><h3 class="section-title">${icon('grid')}CSV export</h3><p class="small muted">Tabular history using the filters below (max 500 rows; cells are guarded against formula injection).</p></div>
    </div>
    <div class="card">${filterBar('r')}<div id="tbl">${loading()}</div></div>`;
  const form = view.querySelector('#rfilters'); const tbl = view.querySelector('#tbl');

  async function load() {
    const p = readFilters(form); p.set('limit', 100);
    try {
      const { rows } = await apiList('/scans?' + p);
      if (!ctx.alive()) return;
      dataTable(tbl, [
        { key: 'id', label: '#', cls: 'faint' }, { key: 'filename', label: 'File', cls: 'file-cell' },
        { key: 'prediction', label: 'Verdict', render: r => verdictBadge(r.prediction) },
        { key: 'risk_score', label: 'Risk', render: r => riskCell(r.risk_score) },
        { key: 'scan_time', label: 'Scanned', cls: 'nowrap muted' },
        { key: 'actions', label: 'Download', sortable: false, render: r => `<span class="actions">
          <button class="btn btn-sm" data-dl="pdf" data-id="${r.id}" ${cfg.pdf_reports ? '' : 'disabled'}>PDF</button>
          <button class="btn btn-sm" data-dl="json" data-id="${r.id}">JSON</button>
          <a class="btn btn-sm btn-ghost" href="#/scans/${r.id}">View</a></span>` },
      ], rows, { emptyHtml: empty('No reports available', 'Reports are generated from completed scans.', '', 'report') });
    } catch (err) { tbl.innerHTML = errorState(err); }
  }
  tbl.addEventListener('click', async e => {
    const b = e.target.closest('[data-dl]');
    if (!b) return;
    b.disabled = true;
    try { await download(`/scans/${b.dataset.id}/report.${b.dataset.dl}`, `trojanscan-ai-report-${b.dataset.id}.${b.dataset.dl}`); toast('Report downloaded', 'success'); }
    catch (err) { toast(err.message, 'error'); }
    b.disabled = false;
  });
  form.addEventListener('input', () => { clearTimeout(timer); timer = setTimeout(load, 300); });
  form.addEventListener('submit', e => e.preventDefault());
  form.addEventListener('reset', () => setTimeout(load));
  view.querySelector('#csv').addEventListener('click', async e => {
    const b = e.currentTarget; b.disabled = true;
    try { await download('/scans/export.csv?' + readFilters(form), 'trojanscan-ai-history.csv'); toast('CSV exported', 'success'); }
    catch (err) { toast(err.message, 'error'); }
    b.disabled = false;
  });
  await load();
}
