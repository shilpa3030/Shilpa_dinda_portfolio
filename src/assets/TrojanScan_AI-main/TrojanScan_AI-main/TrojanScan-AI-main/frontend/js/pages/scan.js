import { api, uploadScan } from '../api.js';
import { esc, icon, fmtBytes, toast, alertBox, copyButton } from '../ui.js';

const SIGNATURES = [
  [[0x4d, 0x5a], 'Windows executable (MZ/PE)', true],
  [[0x50, 0x4b, 0x03, 0x04], 'ZIP archive / Office document', false],
  [[0x25, 0x50, 0x44, 0x46], 'PDF document', false],
  [[0xd0, 0xcf, 0x11, 0xe0], 'OLE compound file (legacy Office / MSI)', false],
  [[0x7f, 0x45, 0x4c, 0x46], 'Linux ELF executable', false],
  [[0x52, 0x61, 0x72, 0x21], 'RAR archive', false],
  [[0x37, 0x7a, 0xbc, 0xaf], '7-Zip archive', false],
  [[0x1f, 0x8b], 'GZIP archive', false],
];

function detect(bytes) {
  for (const [magic, label, ok] of SIGNATURES) if (magic.every((b, i) => bytes[i] === b)) return { label, ok };
  if (!bytes.length) return { label: 'Empty file', ok: false };
  const sample = bytes.slice(0, 4096);
  const utf16 = (sample[0] === 0xff && sample[1] === 0xfe) || (sample[0] === 0xfe && sample[1] === 0xff);
  const printable = sample.filter(b => b === 9 || b === 10 || b === 13 || (b >= 32 && b !== 127)).length / sample.length;
  return !sample.includes(0) && printable > 0.95 || utf16 ? { label: 'Text / script', ok: true } : { label: 'Unrecognised binary data', ok: false };
}

async function sha256(buf) {
  if (!crypto?.subtle) return null; // only available on https or localhost
  const digest = await crypto.subtle.digest('SHA-256', buf);
  return [...new Uint8Array(digest)].map(b => b.toString(16).padStart(2, '0')).join('');
}

export async function render(view, ctx) {
  const cfg = await api('/config');
  if (!ctx.alive()) return;
  const allowed = [...cfg.supported.pe, ...cfg.supported.script, ...cfg.supported.text, ...cfg.supported.generic];
  let file = null;
  view.innerHTML = `
    <div class="page-intro"><div><h2>Scan a file</h2><p>Files are analysed statically in an isolated worker and are <b>never executed</b>. Uploads are ${cfg.keep_uploads ? 'retained on the server per configuration' : 'deleted immediately after analysis'}.</p></div></div>
    <div class="grid grid-2-1">
      <div class="stack">
        <div class="card">
          <div class="dropzone" id="drop" tabindex="0" role="button" aria-describedby="dropHelp">
            ${icon('upload', 40)}<h3>Drag &amp; drop a file here</h3>
            <p class="muted" id="dropHelp">or press to browse · max ${cfg.max_upload_mb} MB</p>
            <input type="file" id="fileInput" hidden>
          </div>
        </div>
        <div class="card" id="fileCard" hidden></div>
        <div class="card" id="progressCard" hidden aria-live="polite"></div>
      </div>
      <div class="stack">
        <div class="card"><h3 class="section-title">${icon('check')}Genuinely analysed</h3>
          <p class="small"><b>Windows executables</b><br>${cfg.supported.pe.map(e => `<span class="tag">.${esc(e)}</span>`).join('')}</p>
          <p class="small"><b>Scripts</b> (rule-based)<br>${cfg.supported.script.map(e => `<span class="tag">.${esc(e)}</span>`).join('')}</p>
          <p class="small"><b>Text / config</b> (rule-based)<br>${cfg.supported.text.map(e => `<span class="tag">.${esc(e)}</span>`).join('')}</p>
          <p class="small muted">.bin / .dat are accepted only when their signature is PE or text.</p></div>
        <div class="card"><h3 class="section-title">${icon('alert')}Not supported yet</h3>
          <p class="small muted">These formats are detected by signature and refused with an explanation rather than given a misleading verdict:</p>
          <ul class="clean small">${cfg.supported.unsupported_formats.map(f => `<li>${esc(f)}</li>`).join('')}</ul></div>
      </div>
    </div>`;

  const drop = view.querySelector('#drop'); const input = view.querySelector('#fileInput');
  const fileCard = view.querySelector('#fileCard'); const progressCard = view.querySelector('#progressCard');

  async function pick(f) {
    if (!f) return;
    file = f; progressCard.hidden = true;
    const ext = f.name.includes('.') ? f.name.split('.').pop().toLowerCase() : '';
    const problems = [];
    if (!allowed.includes(ext)) problems.push(`Extension “.${ext || 'none'}” is not on the allow-list.`);
    if (f.size > cfg.max_upload_mb * 1024 * 1024) problems.push(`File is larger than the ${cfg.max_upload_mb} MB limit.`);
    if (f.size === 0) problems.push('File is empty.');
    fileCard.hidden = false;
    fileCard.innerHTML = `<h3 class="section-title">${icon('file')}Selected file</h3><div class="loading"><span class="spinner"></span>Reading file locally…</div>`;
    let hash = null; let sig = { label: 'unknown', ok: true };
    if (f.size <= cfg.max_upload_mb * 1024 * 1024 && f.size > 0) {
      const buf = await f.arrayBuffer();
      sig = detect(new Uint8Array(buf, 0, Math.min(buf.byteLength, 8192)));
      hash = await sha256(buf);
      if (!sig.ok) problems.push(`Content looks like “${sig.label}”, which TrojanScan-AI cannot analyse yet.`);
    }
    if (file !== f || !ctx.alive()) return;
    fileCard.innerHTML = `
      <h3 class="section-title">${icon('file')}Selected file</h3>
      <dl class="kv">
        <dt>Name</dt><dd>${esc(f.name)}</dd>
        <dt>Size</dt><dd>${fmtBytes(f.size)} (${f.size.toLocaleString()} bytes)</dd>
        <dt>Extension</dt><dd>.${esc(ext || '—')}</dd>
        <dt>Detected type</dt><dd>${esc(sig.label)} <span class="faint small">(signature check in browser; the server re-verifies)</span></dd>
        <dt>SHA-256</dt><dd>${hash ? `<span class="hash">${hash}</span>${copyButton(hash)}` : '<span class="muted">computed by the server</span>'}</dd>
      </dl>
      ${problems.length ? `<div style="margin-top:12px">${alertBox('warn', `<p><b>This file will probably be rejected:</b></p><ul class="clean">${problems.map(p => `<li>${esc(p)}</li>`).join('')}</ul>`)}</div>` : ''}
      <div class="actions" style="margin-top:14px">
        <button class="btn btn-primary" id="go">${icon('shield')} Analyse file</button>
        <button class="btn btn-ghost" id="clear">Choose another</button>
      </div>`;
    fileCard.querySelector('#go').addEventListener('click', submit);
    fileCard.querySelector('#clear').addEventListener('click', () => { file = null; input.value = ''; fileCard.hidden = true; drop.focus(); });
  }

  function steps(active) {
    const names = ['Upload', 'Signature & static analysis', 'ML + threat intel', 'Risk assessment'];
    return `<div class="steps">${names.map((n, i) => `<span class="step ${i < active ? 'done' : i === active ? 'active' : ''}">${i < active ? icon('check', 14) : ''}${esc(n)}</span>`).join('')}</div>`;
  }

  async function submit() {
    const btn = fileCard.querySelector('#go'); btn.disabled = true;
    progressCard.hidden = false;
    progressCard.innerHTML = `<h3>Analysing ${esc(file.name)}</h3>${steps(0)}<div class="progress"><span id="bar"></span></div><p class="small muted" id="ptext">Uploading… 0%</p>`;
    const bar = progressCard.querySelector('#bar'); const ptext = progressCard.querySelector('#ptext');
    try {
      const report = await uploadScan(file, (phase, frac) => {
        if (phase === 'upload') { bar.style.width = `${Math.round(frac * 100)}%`; ptext.textContent = `Uploading… ${Math.round(frac * 100)}%`; }
        else {
          progressCard.querySelector('.steps').outerHTML = steps(1);
          progressCard.querySelector('.progress').classList.add('indeterminate');
          ptext.textContent = 'Running isolated static analysis, ML model and threat-intel checks…';
        }
      });
      toast(`Scan complete: ${report.verdict} (risk ${Math.round(report.risk_score)})`, report.prediction === 'SAFE' ? 'success' : 'warn');
      ctx.navigate(`scans/${report.id}`);
    } catch (err) {
      if (!ctx.alive()) return;
      progressCard.innerHTML = alertBox('error', `<p><b>Scan not completed.</b> ${esc(err.message)}</p>${err.status === 415 ? '<p class="small">No verdict was produced, so nothing was stored.</p>' : ''}`);
      btn.disabled = false;
    }
  }

  drop.addEventListener('click', () => input.click());
  drop.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); input.click(); } });
  input.addEventListener('change', () => pick(input.files[0]));
  drop.addEventListener('dragover', e => { e.preventDefault(); drop.classList.add('over'); });
  drop.addEventListener('dragleave', () => drop.classList.remove('over'));
  drop.addEventListener('drop', e => { e.preventDefault(); drop.classList.remove('over'); pick(e.dataTransfer.files[0]); });
}
