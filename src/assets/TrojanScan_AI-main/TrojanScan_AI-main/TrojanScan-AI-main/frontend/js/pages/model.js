import { api } from '../api.js';
import { esc, icon, fmtPct, fmtMs, alertBox, dataTable } from '../ui.js';
import { hbars } from '../charts.js';

const LABEL = { SAFE: 'Likely Safe', SUSPICIOUS: 'Suspicious', MALICIOUS: 'Likely Malicious' };
const kpi = (label, value, sub, tone = '') => `<div class="card kpi ${tone}"><div class="kpi-label">${esc(label)}</div><div class="kpi-value">${value}</div><div class="kpi-sub">${esc(sub)}</div></div>`;

function confusion(cm) {
  const max = Math.max(1, ...cm.matrix.flat());
  return `<div class="table-wrap"><table class="cm"><thead><tr><th>True ↓ / Predicted →</th>${cm.labels.map(l => `<th>${esc(LABEL[l])}</th>`).join('')}</tr></thead>
    <tbody>${cm.matrix.map((row, i) => `<tr><th>${esc(LABEL[cm.labels[i]])}</th>${row.map((v, j) => {
      const a = (v / max) * 0.85; const color = i === j ? `rgba(34,197,94,${a})` : `rgba(239,68,68,${a})`;
      return `<td style="background:${v ? color : 'transparent'}" title="${v} test files: true ${cm.labels[i]}, predicted ${cm.labels[j]}">${v}</td>`;
    }).join('')}</tr>`).join('')}</tbody></table></div>`;
}

export async function render(view, ctx) {
  const d = await api('/model');
  if (!ctx.alive()) return;
  const st = d.status; const c = d.card || {};
  if (st.status !== 'ready') {
    view.innerHTML = `${alertBox('warn', `<p><b>Model status: ${esc(st.status)}.</b> ${esc(st.message)}</p>
      <p>Scans still run using heuristic analysis only. To train the model run:</p><p><code>python ml/train_model.py</code></p>`)}
      <div class="card" style="margin-top:16px"><h3>Scoring without a model</h3><p class="muted">Final score = heuristic score. Verdict bands: &lt; 30 Likely Safe, 30–69 Suspicious, ≥ 70 Likely Malicious (requires heuristic score ≥ 50 or confirmed threat intelligence).</p></div>`;
    return;
  }
  const m = c.metrics; const mal = m.malicious_vs_rest; const thr = m.threat_vs_safe; const ds = c.dataset;
  const w = d.scoring.model_weight;
  view.innerHTML = `
    <div class="page-intro"><div><h2>Model performance & evaluation</h2><p>Held-out evaluation of <span class="mono">${esc(st.version)}</span>, trained ${esc(c.trained_at)}.</p></div></div>
    ${ds.synthetic ? alertBox('warn', `<p><b>These metrics describe synthetic demonstration data, not real-world malware.</b> Near-perfect scores are expected because the synthetic classes were generated from separable value ranges. Replace <code>ml/dataset.csv</code> with a documented, labelled dataset and retrain before relying on the model.</p>`) : ''}
    <div class="grid grid-4" style="margin-top:16px">
      ${kpi('Accuracy', fmtPct(m.accuracy), `${c.split.test_rows} held-out test files`)}
      ${kpi('Macro F1', fmtPct(m.macro_f1), `CV on training split: ${fmtPct(c.cross_validation.mean)} ± ${fmtPct(c.cross_validation.std)}`)}
      ${kpi('False-negative rate (malicious)', fmtPct(mal.false_negative_rate), `${mal.fn} malicious files missed`, mal.false_negative_rate > 0.05 ? 't-mal' : 't-safe')}
      ${kpi('False-positive rate (malicious)', fmtPct(mal.false_positive_rate), `${mal.fp} non-malicious files flagged`, mal.false_positive_rate > 0.05 ? 't-susp' : 't-safe')}
      ${kpi('Threats rated safe', fmtPct(thr.false_negative_rate), `${thr.fn} suspicious/malicious → Likely Safe`, thr.false_negative_rate > 0.02 ? 't-mal' : 't-safe')}
      ${kpi('Safe files flagged', fmtPct(thr.false_positive_rate), `${thr.fp} safe → suspicious/malicious`)}
      ${kpi('Inference latency (p95)', fmtMs(c.latency.single_p95_ms), `mean ${fmtMs(c.latency.single_mean_ms)} per file at training time`)}
      ${kpi('Live inference latency', d.runtime.scans ? fmtMs(d.runtime.avg_latency_ms) : '—', d.runtime.scans ? `avg over ${d.runtime.scans} scans (p95 ${fmtMs(d.runtime.p95_latency_ms)})` : 'no PE scans with this model yet')}
    </div>
    <div class="grid grid-2" style="margin-top:16px">
      <div class="card"><h3 class="section-title">${icon('grid')}Confusion matrix (test set)</h3>${confusion(m.confusion_matrix)}
        <p class="small muted" style="margin-top:10px">In critical infrastructure the most dangerous cell is a threat predicted as Likely Safe (bottom-left area) — monitor it closely after retraining.</p></div>
      <div class="card"><h3 class="section-title">${icon('chart')}Per-class metrics</h3><div id="perclass"></div>
        <p class="small muted" style="margin-top:10px">Calibration: log-loss ${m.log_loss}, mean Brier score ${m.brier_score} (lower is better).</p></div>
    </div>
    <div class="grid grid-2" style="margin-top:16px">
      <div class="card"><h3 class="section-title">${icon('cpu')}Feature importance</h3>
        ${hbars(Object.entries(c.feature_importance).map(([k, v]) => ({ label: k, value: v })), { fmt: v => v.toFixed(3) })}</div>
      <div class="card"><h3 class="section-title">${icon('book')}Training & data</h3><dl class="kv">
        <dt>Algorithm</dt><dd>${esc(c.algorithm)}</dd><dt>Calibration</dt><dd>${esc(c.calibration)}</dd>
        <dt>Dataset</dt><dd>${esc(ds.name)} — <b>${ds.synthetic ? 'synthetic' : 'real'}</b><br><span class="small muted">${esc(ds.source)}</span></dd>
        <dt>Rows</dt><dd>${ds.rows_raw} raw → ${ds.rows_used} used (${ds.duplicates_removed} duplicates, ${ds.label_conflicts_removed} label conflicts, ${ds.invalid_rows_removed} invalid removed${ds.pe_only ? '; PE rows only' : ''})</dd>
        <dt>Split</dt><dd>${esc(c.split.method)}: ${c.split.train_rows} train / ${c.split.test_rows} test (seed ${c.split.seed})</dd>
        <dt>Dataset SHA-256</dt><dd class="hash">${esc(ds.sha256)}</dd><dt>Model SHA-256</dt><dd class="hash">${esc(c.model_sha256)}</dd>
        <dt>Environment</dt><dd>scikit-learn ${esc(c.sklearn_version)}, Python ${esc(c.python_version)}</dd>
      </dl></div>
    </div>
    <div class="grid grid-2" style="margin-top:16px">
      <div class="card"><h3 class="section-title">${icon('result')}How the model is used in the risk score</h3>
        <ul class="clean small">
          <li>Applied to Windows PE files only; scripts and text use static rules alone.</li>
          <li>Model score = 100 × (P(malicious) + 0.5 × P(suspicious)).</li>
          <li>Final score = ${(1 - w).toFixed(1)} × heuristic + ${w.toFixed(1)} × model (configurable via <code>MODEL_WEIGHT</code>).</li>
          <li>Bands: &lt; ${d.scoring.thresholds.suspicious} Likely Safe, ${d.scoring.thresholds.suspicious}–${d.scoring.thresholds.malicious - 1} Suspicious, ≥ ${d.scoring.thresholds.malicious} Likely Malicious.</li>
          <li>${ds.synthetic ? 'Because this model is trained on synthetic data it is flagged unreliable: it can raise a file to Suspicious but never alone to Likely Malicious.' : 'A reliable model score ≥ 80 counts as strong evidence for a Likely Malicious verdict.'}</li>
        </ul></div>
      <div class="card"><h3 class="section-title">${icon('alert')}Intended use & limitations</h3><p class="small">${esc(c.intended_use)}</p>
        <ul class="clean small">${c.limitations.map(l => `<li>${esc(l)}</li>`).join('')}</ul></div>
    </div>`;
  dataTable(view.querySelector('#perclass'), [
    { key: 'cls', label: 'Class', render: r => esc(LABEL[r.cls]) },
    { key: 'precision', label: 'Precision', render: r => fmtPct(r.precision) }, { key: 'recall', label: 'Recall', render: r => fmtPct(r.recall) },
    { key: 'f1', label: 'F1', render: r => fmtPct(r['f1-score']) }, { key: 'support', label: 'Support' },
  ], Object.entries(m.per_class).map(([cls, v]) => ({ cls, ...v })));
}
