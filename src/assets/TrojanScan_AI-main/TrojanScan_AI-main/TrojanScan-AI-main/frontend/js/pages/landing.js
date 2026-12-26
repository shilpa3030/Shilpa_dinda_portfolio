import { esc, icon } from '../ui.js';

const FEATURES = [
  ['shield', 'Safe static analysis', 'Files are read as bytes and never executed. Parsing runs in an isolated, time-limited worker process.'],
  ['cpu', 'Layered detection', 'PE structure, imports, entropy and documented script rules, combined with a calibrated machine-learning model.'],
  ['result', 'Explainable risk score', 'Every 0–100 score lists its evidence, the model contribution, guard rules, recommended next steps and limitations.'],
  ['radar', 'Threat intelligence', 'Offline hash blocklist plus optional VirusTotal hash lookups. Only hashes leave the machine — never your files.'],
  ['report', 'Audit-ready reports', 'Download PDF or JSON reports with methodology and limitations for change-management records.'],
  ['lock', 'Secure by design', 'Role-based access, CSRF protection, rate limiting, signature-based file checks and automatic upload deletion.'],
];

export async function render(view, { user, me, navigate }) {
  const regOpen = me?.registration_open;
  view.innerHTML = `
  <div class="landing">
    <div class="landing-nav">
      <a class="brand" href="#/"><span class="brand-logo" aria-hidden="true"></span><span><strong>TrojanScan</strong><em>-AI</em><small>Critical power infrastructure</small></span></a>
      <div class="actions">
        <button class="icon-btn" id="landTheme" aria-label="Toggle theme">${icon('sun')}</button>
        ${user ? `<a class="btn btn-primary" href="#/dashboard">Open dashboard</a>`
               : `<a class="btn btn-ghost" href="#/login">Sign in</a>${regOpen ? `<a class="btn btn-primary" href="#/register">${me.first_user ? 'Set up admin account' : 'Create account'}</a>` : ''}`}
      </div>
    </div>
    <section class="hero">
      <div>
        <div class="pill-row"><span class="tag">SCADA</span><span class="tag">Head End Systems</span><span class="tag">MDMS</span><span class="tag">Billing software</span></div>
        <h1>AI-Powered Malware Detection for <span>Critical Power Infrastructure</span></h1>
        <p class="lead">Intelligent Malware Detection. Stronger Power Infrastructure. TrojanScan-AI helps security analysts and authorised utility IT teams assess Windows executables and scripts for Trojan and malware indicators <b>before</b> they reach operational systems.</p>
        <div class="actions">
          ${user ? `<a class="btn btn-primary btn-lg" href="#/scan">${icon('upload')} Scan a file</a>`
                 : `<a class="btn btn-primary btn-lg" href="#/${regOpen && me.first_user ? 'register' : 'login'}">${icon('bolt')} Get started</a>`}
          <a class="btn btn-lg" href="#how">How it works</a>
        </div>
      </div>
      <div class="hero-art" aria-hidden="true"></div>
    </section>
    <section class="grid grid-3 feature-grid">
      ${FEATURES.map(([ic, t, d]) => `<div class="card feature">${icon(ic, 26)}<h3>${esc(t)}</h3><p class="muted">${esc(d)}</p></div>`).join('')}
    </section>
    <section class="card" id="how" style="margin-top:24px">
      <h2>How an assessment works</h2>
      <div class="grid grid-4" style="margin-top:12px">
        <div><h4>1 · Validate</h4><p class="small muted">Size limit, extension allow-list and magic-byte signature check. Unsupported formats are refused, never guessed.</p></div>
        <div><h4>2 · Analyse</h4><p class="small muted">Headers, sections, imports, entropy, strings and script rules are extracted in an isolated worker.</p></div>
        <div><h4>3 · Score</h4><p class="small muted">Capped heuristic evidence is blended with a calibrated Random Forest; confirmed intel and strong evidence apply guard rules.</p></div>
        <div><h4>4 · Report</h4><p class="small muted">Verdict, reasons, evidence, recommendations and limitations — stored in history and exportable.</p></div>
      </div>
    </section>
    <section class="alert alert-warn" style="margin-top:24px">${icon('alert')}<div><p><b>Responsible use.</b> TrojanScan-AI is a laboratory analysis aid. It never connects to live SCADA, HES, MDMS or billing systems, never executes uploaded files, and does not certify software for production. A clean result does not guarantee safety and no static tool can promise zero-day detection — always combine it with isolated testing and qualified security review.</p></div></section>
  </div>`;
  view.querySelector('#landTheme').addEventListener('click', () => document.getElementById('themeBtn').click());
  view.querySelector('a[href="#how"]').addEventListener('click', e => { e.preventDefault(); view.querySelector('#how').scrollIntoView({ behavior: 'smooth' }); });
}
