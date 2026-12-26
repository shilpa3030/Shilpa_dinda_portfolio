import { apiList, download } from '../api.js';
import { esc, icon, dataTable, scanColumns, empty, toast, loading, errorState } from '../ui.js';

const PAGE = 25;

export function filterBar(prefix = '') {
  return `<form class="filters" id="${prefix}filters" role="search">
    <div class="field grow"><label for="${prefix}q">Search</label><input class="input" id="${prefix}q" name="q" placeholder="File name or SHA-256…" autocomplete="off"></div>
    <div class="field"><label for="${prefix}label">Classification</label><select class="select" id="${prefix}label" name="label">
      <option value="">All</option><option value="SAFE">Likely Safe</option><option value="SUSPICIOUS">Suspicious</option><option value="MALICIOUS">Likely Malicious</option></select></div>
    <div class="field"><label for="${prefix}risk">Risk level</label><select class="select" id="${prefix}risk" name="risk">
      <option value="">Any</option><option value="low">Low (&lt; 30)</option><option value="medium">Medium (30–69)</option><option value="high">High (≥ 70)</option></select></div>
    <div class="field"><label for="${prefix}from">From</label><input class="input" type="date" id="${prefix}from" name="date_from"></div>
    <div class="field"><label for="${prefix}to">To</label><input class="input" type="date" id="${prefix}to" name="date_to"></div>
    <button class="btn btn-ghost" type="reset">Clear</button>
  </form>`;
}

export function readFilters(form) {
  const p = new URLSearchParams();
  for (const [k, v] of new FormData(form)) if (String(v).trim()) p.set(k, String(v).trim());
  return p;
}

export async function render(view, ctx) {
  let sort = { key: 'id', dir: 'desc' }; let offset = 0; let timer;
  view.innerHTML = `
    <div class="page-intro"><div><h2>Scan history</h2><p>Search, filter and sort every stored scan. Click a row to open its full report.</p></div>
      <button class="btn" id="csv">${icon('download', 16)} Export CSV</button></div>
    <div class="card">${filterBar()}<div id="tbl">${loading()}</div><div class="pager" id="pager"></div></div>`;
  const form = view.querySelector('#filters'); const tbl = view.querySelector('#tbl'); const pager = view.querySelector('#pager');

  async function load() {
    const p = readFilters(form);
    p.set('sort', sort.key); p.set('order', sort.dir); p.set('limit', PAGE); p.set('offset', offset);
    try {
      const { rows, total } = await apiList('/scans?' + p);
      if (!ctx.alive()) return;
      dataTable(tbl, scanColumns(), rows, {
        sort, onSort: s => { sort = s; offset = 0; load(); }, onRow: r => ctx.navigate(`scans/${r.id}`),
        emptyHtml: total === 0 && !p.get('q') && [...p.keys()].length <= 4
          ? empty('No scans recorded yet', 'Analysed files will be listed here.', '', 'history')
          : empty('No matching scans', 'Try widening the filters.', '', 'search'),
      });
      const end = Math.min(offset + PAGE, total);
      pager.innerHTML = total ? `<span>Showing ${offset + 1}–${end} of ${total}</span><span class="actions">
        <button class="btn btn-sm" id="prev" ${offset === 0 ? 'disabled' : ''}>← Previous</button>
        <button class="btn btn-sm" id="next" ${end >= total ? 'disabled' : ''}>Next →</button></span>` : '';
      pager.querySelector('#prev')?.addEventListener('click', () => { offset = Math.max(0, offset - PAGE); load(); });
      pager.querySelector('#next')?.addEventListener('click', () => { offset += PAGE; load(); });
    } catch (err) { tbl.innerHTML = errorState(err); pager.innerHTML = ''; }
  }
  form.addEventListener('input', e => { clearTimeout(timer); timer = setTimeout(() => { offset = 0; load(); }, e.target.name === 'q' ? 300 : 0); });
  form.addEventListener('submit', e => e.preventDefault());
  form.addEventListener('reset', () => setTimeout(() => { offset = 0; load(); }));
  view.querySelector('#csv').addEventListener('click', async e => {
    const b = e.currentTarget; b.disabled = true;
    try { await download('/scans/export.csv?' + readFilters(form), 'trojanscan-ai-history.csv'); toast('CSV exported (max 500 rows)', 'success'); }
    catch (err) { toast(err.message, 'error'); }
    b.disabled = false;
  });
  await load();
}
