import { api, apiList, download } from '../api.js';
import { esc, icon, fmtBytes, fmtMs, fmtPct, verdictBadge, riskColor, sevChip, empty, alertBox, toast, copyButton, dataTable, COLORS } from '../ui.js';
import { gauge, hbars } from '../charts.js';

const kv = rows => `<dl class="kv">${rows.filter(r => r).map(([k, v]) => `<dt>${esc(k)}</dt><dd>${v}</dd>`).join('')}</dl>`;
const yesNo = v => v == null ? '—' : v ? 'Yes' : 'No';
const tsDate = ts => ts ? `${new Date(ts * 1000).toISOString().replace('T', ' ').slice(0, 19)} UTC <span class="faint">(${ts})</span>` : '—';

function indicatorsHtml(inds) {
  if (!inds.length) return empty('No indicators matched', 'None of the static detection rules fired for this file. This does not prove the file is safe.', '', 'check');
  return inds.map(i => `
    <div class="indicator">
      <div class="indicator-head">${sevChip(i.severity)}<b>${esc(i.title)}</b><span class="tag">${esc(i.category)}</span>
        <span class="small ${i.weight ? '' : 'faint'}" title="Heuristic weight before category caps">${i.weight ? `+${i.weight}` : 'context'}</span></div>
      ${i.description ? `<div class="small muted" style="margin-top:4px">${esc(i.description)}</div>` : ''}
      ${i.evidence ? `<div class="evidence">Evidence: <code>${esc(i.evidence)}</code></div>` : ''}
    </div>`).join('');
}

function modelHtml(m) {
  if (!m.applied) {
    return alertBox(m.status === 'not_applicable' ? 'info' : 'warn',
      `<p><b>Model not applied</b> (${esc(m.status)}). ${esc(m.message || '')}</p><p class="small">The verdict relies on static indicators only.</p>`);
  }
  const p = m.probabilities || {};
  return `${!m.reliable ? alertBox('warn', '<p>Demo model trained on <b>synthetic data</b> — probabilities are illustrative and calibrated on that synthetic distribution only.</p>') : ''}
    <div style="margin-top:12px">${kv([
      ['Prediction', verdictBadge(m.prediction)],
      ['Calibrated confidence', `${fmtPct(m.confidence)} <span class="faint small">(not a probability of infection)</span>`],
      ['Model version', `<span class="mono">${esc(m.version)}</span>`],
      ['Inference time', fmtMs(m.latency_ms)],
    ])}</div>
    <h4 style="margin-top:14px">Class probabilities</h4>
    ${hbars(['MALICIOUS', 'SUSPICIOUS', 'SAFE'].map(k => ({ label: { SAFE: 'Likely Safe', SUSPICIOUS: 'Suspicious', MALICIOUS: 'Likely Malicious' }[k], value: p[k] || 0, color: COLORS[k] })), { max: 1, fmt: v => fmtPct(v) })}`;
}

function intelHtml(t) {
  const sources = t.checked_sources?.length ? t.checked_sources.map(s => `<span class="tag">${esc(s)}</span>`).join('') : '<span class="muted">No sources configured</span>';
  const matches = (t.matches || []).map(m => alertBox(m.confirmed ? 'error' : 'warn',
    `<p><b>${esc(m.source)}</b> — ${esc(m.type)}${m.confirmed ? ' (confirmed)' : ''}</p><p class="small">${esc(m.detail)}<br><span class="faint">Retrieved ${esc(m.retrieved_at)}${m.cached ? ' · cached' : ''}</span>
     ${m.link ? ` · <a href="${esc(m.link)}" target="_blank" rel="noopener noreferrer">open source</a>` : ''}</p>`)).join('');
  const errors = (t.errors || []).map(e => `<li>${esc(e)}</li>`).join('');
  return `<p class="small">Sources checked: ${sources}</p>
    ${matches || `<p class="small muted">${t.checked_sources?.length ? 'No matches for this hash.' : 'Configure a local blocklist or VirusTotal in .env to enable hash lookups.'}</p>`}
    ${errors ? alertBox('warn', `<p><b>Lookups that failed</b> (scan continued):</p><ul class="clean">${errors}</ul>`) : ''}
    <p class="small faint" style="margin-top:8px">Threat intelligence is distinct from heuristics and model output. Only the file hash is ever sent to external services.</p>`;
}

function peHtml(r) {
  const pe = r.pe_info || {}; const d = r.details || {};
  if (!d.sections?.length && !d.pe_error) return '';
  const secHost = `<div id="secTable"></div>`;
  return `<details class="card" open><summary>${icon('cpu', 16)} Executable structure</summary>
    ${d.pe_error ? alertBox('warn', `<p>PE parsing error: <code>${esc(d.pe_error)}</code></p>`) : ''}
    <div class="grid grid-2">
      <div>${kv([
        ['Machine', esc(pe.machine)], ['Architecture', pe.is_64bit == null ? '—' : pe.is_64bit ? '64-bit' : '32-bit'],
        ['DLL', yesNo(pe.is_dll)], ['Compile timestamp', tsDate(pe.timestamp)],
        ['Entry point section', esc(pe.entry_point_section || '—')],
        ['Authenticode signature', `${yesNo(pe.signature_present)} <span class="faint small">(presence only, not verified)</span>`],
        ['Imphash', pe.imphash ? `<span class="hash">${esc(pe.imphash)}</span>` : '—'],
        ['Overlay data', fmtBytes(pe.overlay_size)], ['TLS callbacks directory', yesNo(pe.has_tls)],
        ['Imports / exports', `${d.import_count ?? d.imports?.length ?? 0} / ${d.exports?.length ?? 0}`],
      ])}</div>
      <div><h4>Suspicious imported APIs</h4>${d.suspicious_imports?.length ? d.suspicious_imports.map(a => `<span class="tag">${esc(a)}</span>`).join('') : '<p class="small muted">None of the tracked APIs are imported.</p>'}
        ${(d.urls?.length || d.ips?.length) ? `<h4 style="margin-top:12px">Embedded network indicators</h4><ul class="clean small mono">${[...(d.urls || []), ...(d.ips || [])].slice(0, 15).map(u => `<li>${esc(u)}</li>`).join('')}</ul>` : ''}</div>
    </div>
    <h4 style="margin-top:14px">Sections</h4>${secHost}
    ${d.imports?.length ? `<details style="margin-top:12px"><summary class="small">Show imported functions (${d.imports.length}${d.import_count > d.imports.length ? ` of ${d.import_count}` : ''})</summary><div class="small mono" style="columns:2;margin-top:8px">${d.imports.map(i => `<div>${esc(i)}</div>`).join('')}</div></details>` : ''}
  </details>`;
}

export async function render(view, ctx) {
  let id = ctx.params[0];
  if (!id) {
    const { rows } = await apiList('/scans?limit=1');
    if (!ctx.alive()) return;
    if (!rows.length) {
      view.innerHTML = `<div class="card">${empty('No scan results yet', 'Results appear here after you analyse a file.',
        ['admin', 'analyst'].includes(ctx.user.role) ? `<a class="btn btn-primary" href="#/scan">${icon('upload')} Scan a file</a>` : '', 'result')}</div>`;
      return;
    }
    id = rows[0].id;
  }
  if (!/^\d+$/.test(String(id))) throw new Error('Invalid scan id');
  const r = await api(`/scans/${id}`);
  if (!ctx.alive()) return;
  const color = riskColor(r.risk_score);
  const s = r.scores || {};
  const h = r.hashes || { sha256: r.sha256 };
  const legacy = r.schema !== 2;
  view.innerHTML = `
    <div class="page-intro"><div><h2>${esc(r.filename)}</h2><p>Scan #${r.id} · ${esc(r.scan_time)} · ${esc(r.file_type)}</p></div>
      <div class="actions no-print">
        <button class="btn btn-sm" id="pdf">${icon('download', 16)} PDF report</button>
        <button class="btn btn-sm" id="json">${icon('download', 16)} JSON</button>
        <button class="btn btn-sm btn-ghost" id="print">Print</button>
        ${ctx.user.role === 'admin' ? `<button class="btn btn-sm btn-danger" id="del">${icon('trash', 16)} Delete</button>` : ''}
      </div></div>
    ${legacy ? alertBox('info', '<p>This record was produced by an earlier version of TrojanScan-AI. Score breakdown, model details and threat intel are unavailable — rescan the file for a full report.</p>') : ''}
    <div class="card verdict-card v-border-${esc(r.prediction)}" style="margin-top:${legacy ? 16 : 0}px">
      ${gauge(r.risk_score, color)}
      <div>
        <div class="actions">${verdictBadge(r.prediction, true)}${r.assessment_confidence ? `<span class="tag">Assessment confidence: ${esc(r.assessment_confidence)}</span>` : ''}
          ${r.threat_intel?.confirmed ? '<span class="chip sev-critical">Threat-intel match</span>' : ''}</div>
        <p style="margin-top:10px">${esc(r.explanation)}</p>
        ${!legacy ? `<div class="score-split">
          <div><span class="small muted">Heuristic evidence</span><b>${s.heuristic ?? '—'}</b><span class="small faint">capped rule score</span></div>
          <div><span class="small muted">ML model</span><b>${s.model ?? 'n/a'}</b><span class="small faint">${r.model?.applied ? 'expected severity' : 'not applied'}</span></div>
          <div><span class="small muted">Final score</span><b style="color:${color}">${s.final}</b><span class="small faint">${esc(s.method || '')}</span></div>
        </div>` : ''}
      </div>
    </div>
    <div class="grid grid-2" style="margin-top:16px">
      <div class="card"><h3 class="section-title">${icon('info')}Why this assessment</h3><ul class="clean">${(r.reasons || []).map(x => `<li>${esc(x)}</li>`).join('') || '<li>No reasoning recorded.</li>'}</ul></div>
      <div class="card"><h3 class="section-title">${icon('check')}Recommended next steps</h3><ul class="clean">${(r.recommendations || []).map(x => `<li>${esc(x)}</li>`).join('') || '<li>—</li>'}</ul></div>
    </div>
    <div class="grid grid-2-1" style="margin-top:16px">
      <div class="card"><div class="card-head"><h3 class="section-title">${icon('alert')}Indicators (${r.indicators.length})</h3><span class="small faint">Evidence, not proof</span></div>${indicatorsHtml(r.indicators)}</div>
      <div class="stack">
        ${s.category_breakdown && Object.keys(s.category_breakdown).length ? `<div class="card"><h3 class="section-title">${icon('chart')}Score by category</h3>
          <p class="small muted">Weights are summed per category and capped to avoid double-counting correlated evidence.</p>
          ${hbars(Object.entries(s.category_breakdown).sort((a, b) => b[1] - a[1]).map(([k, v]) => ({ label: k, value: v })), { max: 40 })}</div>` : ''}
        <div class="card"><h3 class="section-title">${icon('file')}File properties</h3>${kv([
          ['File name', esc(r.filename)], ['Size', `${fmtBytes(r.file_size)} <span class="faint">(${(r.file_size || 0).toLocaleString()} B)</span>`],
          ['Extension', `.${esc(r.extension || r.details?.extension || '—')}`], ['Detected format', esc(r.detected_format || r.file_type)],
          ['Analysis mode', esc(r.analysis_mode || '—')],
          ['SHA-256', `<span class="hash">${esc(h.sha256)}</span>${copyButton(h.sha256)}`],
          h.sha1 && ['SHA-1', `<span class="hash">${esc(h.sha1)}</span>`], h.md5 && ['MD5', `<span class="hash">${esc(h.md5)}</span>`],
          ['Scan duration', fmtMs(r.duration_ms)],
          r.timings && ['Timings', `static ${fmtMs(r.timings.static_ms)} · model ${fmtMs(r.timings.model_ms)} · intel ${fmtMs(r.timings.intel_ms)}${r.timings.isolated_worker ? ' · isolated worker' : ''}`],
        ])}</div>
      </div>
    </div>
    ${!legacy ? `<div class="grid grid-2" style="margin-top:16px">
      <div class="card"><h3 class="section-title">${icon('cpu')}Machine-learning assessment</h3>${modelHtml(r.model || {})}</div>
      <div class="card"><h3 class="section-title">${icon('radar')}Threat intelligence</h3>${intelHtml(r.threat_intel || {})}</div>
    </div>` : ''}
    <div style="margin-top:16px">${peHtml(r)}</div>
    <div class="card" style="margin-top:16px"><h3 class="section-title">${icon('book')}Limitations & methodology</h3>
      <ul class="clean small">${(r.limitations || []).map(x => `<li>${esc(x)}</li>`).join('')}</ul>
      ${r.methodology ? `<p class="small muted" style="margin-top:10px">${esc(r.methodology)}</p>` : ''}</div>`;

  const secHost = view.querySelector('#secTable');
  if (secHost) dataTable(secHost, [
    { key: 'name', label: 'Name', cls: 'mono' },
    { key: 'entropy', label: 'Entropy', render: x => `<span style="color:${x.entropy > 7 ? 'var(--mal)' : 'inherit'}">${x.entropy}</span>` },
    { key: 'executable', label: 'Exec', render: x => yesNo(x.executable) },
    { key: 'writable', label: 'Write', render: x => x.executable && x.writable ? '<b style="color:var(--mal)">Yes</b>' : yesNo(x.writable) },
    { key: 'size', label: 'Raw size', render: x => fmtBytes(x.size) },
    { key: 'virtual_size', label: 'Virtual size', render: x => fmtBytes(x.virtual_size) },
  ], r.details.sections || []);

  const wrap = fn => async e => { const b = e.currentTarget; b.disabled = true; try { await fn(); } catch (err) { toast(err.message, 'error'); } b.disabled = false; };
  view.querySelector('#pdf').addEventListener('click', wrap(() => download(`/scans/${r.id}/report.pdf`, `trojanscan-ai-report-${r.id}.pdf`)));
  view.querySelector('#json').addEventListener('click', wrap(() => download(`/scans/${r.id}/report.json`, `trojanscan-ai-report-${r.id}.json`)));
  view.querySelector('#print').addEventListener('click', () => window.print());
  view.querySelector('#del')?.addEventListener('click', wrap(async () => {
    if (!confirm(`Delete scan #${r.id} (${r.filename}) permanently?`)) return;
    await api(`/scans/${r.id}`, { method: 'DELETE' });
    toast('Scan deleted', 'success'); ctx.navigate('history');
  }));
}
