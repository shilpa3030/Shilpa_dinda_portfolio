import { api } from '../api.js';
import { esc, icon, toast, alertBox, dataTable } from '../ui.js';

const yes = v => (v ? 'Enabled' : 'Disabled');

const API_DOCS = [
  ['GET', '/api/health', 'Service, database and model status (public)'],
  ['POST', '/api/auth/register · /login · /logout', 'Session authentication (JSON body: username, password)'],
  ['GET', '/api/auth/me', 'Current user and registration status'],
  ['POST', '/api/scan', 'Multipart field "file" → scan report (201). Roles: admin, analyst'],
  ['GET', '/api/scans', 'History. Query: q, label, risk, date_from, date_to, sort, order, limit, offset. Header X-Total-Count'],
  ['GET', '/api/scans/{id}', 'Full stored report'],
  ['GET', '/api/scans/{id}/report.pdf · report.json', 'Downloadable reports'],
  ['GET', '/api/scans/export.csv', 'CSV export using the same filters'],
  ['DELETE', '/api/scans/{id}', 'Delete a scan (admin)'],
  ['GET', '/api/stats · /api/insights · /api/model · /api/config', 'Dashboard, insights, model card, non-secret configuration'],
  ['GET/POST/PATCH', '/api/admin/users', 'User management (admin)'],
];

export async function render(view, ctx) {
  const [cfg, health] = await Promise.all([api('/config'), api('/health').catch(e => ({ status: 'error', database: 'unknown', model: e.message }))]);
  if (!ctx.alive()) return;
  const isAdmin = ctx.user.role === 'admin';
  const theme = document.documentElement.dataset.theme;
  view.innerHTML = `
    <div class="page-intro"><div><h2>Settings, help & documentation</h2><p>${esc(cfg.app)} v${esc(cfg.version)} — ${esc(cfg.tagline)}</p></div></div>
    <div class="grid grid-2">
      <div class="stack">
        <div class="card"><h3 class="section-title">${icon('sun')}Appearance</h3>
          <fieldset style="border:0;padding:0;margin:0"><legend class="small muted">Theme</legend>
            <label style="margin-right:16px"><input type="radio" name="theme" value="dark" ${theme === 'dark' ? 'checked' : ''}> Dark</label>
            <label><input type="radio" name="theme" value="light" ${theme === 'light' ? 'checked' : ''}> Light</label></fieldset></div>
        <div class="card"><h3 class="section-title">${icon('lock')}Account</h3>
          <dl class="kv"><dt>Username</dt><dd>${esc(ctx.user.username)}</dd><dt>Role</dt><dd>${esc(ctx.user.role)}</dd>
            <dt>Member since</dt><dd>${esc(ctx.user.created_at)}</dd><dt>Last sign-in</dt><dd>${esc(ctx.user.last_login || '—')}</dd></dl>
          <form id="pwForm" style="margin-top:14px" novalidate><h4>Change password</h4>
            <div class="field"><label for="cur">Current password</label><input class="input" type="password" id="cur" name="current_password" autocomplete="current-password" required></div>
            <div class="field"><label for="new">New password</label><input class="input" type="password" id="new" name="new_password" autocomplete="new-password" minlength="10" required><span class="hint">At least 10 characters, mixing letters with digits or symbols.</span></div>
            <div id="pwMsg"></div><button class="btn btn-primary" type="submit">Update password</button></form></div>
        ${isAdmin ? `<div class="card"><h3 class="section-title">${icon('users')}User management</h3><div id="users"></div>
          <form id="addUser" class="filters" style="margin-top:14px" novalidate>
            <div class="field grow"><label for="nu">New username</label><input class="input" id="nu" name="username" required></div>
            <div class="field grow"><label for="np">Initial password</label><input class="input" id="np" name="password" type="password" autocomplete="new-password" required></div>
            <div class="field"><label for="nr">Role</label><select class="select" id="nr" name="role"><option value="analyst">analyst</option><option value="viewer">viewer</option><option value="admin">admin</option></select></div>
            <button class="btn" type="submit">Add user</button></form></div>` : ''}
      </div>
      <div class="stack">
        <div class="card"><h3 class="section-title">${icon('cpu')}System status & configuration</h3>
          ${alertBox(health.status === 'ok' ? 'success' : 'warn', `<p>Service <b>${esc(health.status)}</b> · database ${esc(health.database)} · model ${esc(health.model)}</p>`)}
          <dl class="kv" style="margin-top:12px">
            <dt>Max upload size</dt><dd>${cfg.max_upload_mb} MB</dd>
            <dt>Isolated analysis worker</dt><dd>${yes(cfg.isolated_worker)} · timeout ${cfg.analysis_timeout_seconds} s</dd>
            <dt>Upload retention</dt><dd>${cfg.keep_uploads ? 'Kept on server (KEEP_UPLOADS=true)' : 'Deleted after analysis'}</dd>
            <dt>Model weight in score</dt><dd>${cfg.model_weight}</dd>
            <dt>Local hash blocklist</dt><dd>${yes(cfg.threat_intel.local_blocklist)}</dd>
            <dt>VirusTotal hash lookups</dt><dd>${yes(cfg.threat_intel.virustotal_enabled)}</dd>
            <dt>Self-registration</dt><dd>${yes(cfg.registration_open)}</dd>
            <dt>PDF reports</dt><dd>${cfg.pdf_reports ? 'Available' : 'Unavailable (install reportlab)'}</dd>
          </dl><p class="small faint" style="margin-top:10px">Configuration is read from environment variables / <code>.env</code> (see <code>.env.example</code>). Secrets are never shown here.</p></div>
        <div class="card"><h3 class="section-title">${icon('book')}How to use TrojanScan-AI</h3><ol class="clean small">
          <li>Open <a href="#/scan">Scan File</a> and drop a Windows executable or script (max ${cfg.max_upload_mb} MB).</li>
          <li>Check the name, size, detected type and SHA-256, then press <b>Analyse file</b>.</li>
          <li>Read the verdict together with its reasons, indicators and limitations on the result page.</li>
          <li>Download a PDF/JSON report for your change-management or incident record.</li>
          <li>Review trends in the <a href="#/dashboard">Dashboard</a> and <a href="#/insights">Threat Insights</a>.</li></ol>
          <h4 style="margin-top:12px">Verdicts</h4><ul class="clean small">
          <li><span class="badge v-SAFE">Likely Safe</span> no significant indicators — not a guarantee of safety.</li>
          <li><span class="badge v-SUSPICIOUS">Suspicious</span> concerning or uncertain evidence — needs analyst review.</li>
          <li><span class="badge v-MALICIOUS">Likely Malicious</span> strong evidence or confirmed threat intelligence.</li></ul></div>
        <div class="card"><h3 class="section-title">${icon('shield')}Power-sector responsible use</h3><ul class="clean small">
          <li>Never connect TrojanScan-AI to live SCADA, HES, MDMS or billing production systems.</li>
          <li>Uploaded files are never executed; do not use this tool to run or modify operational equipment.</li>
          <li>Results are laboratory analysis, not production certification. Combine with isolated testing and qualified security review before deployment.</li>
          <li>Do not send confidential vendor software to third-party services. External lookups (if enabled) send only file hashes.</li>
          <li>No static analysis tool can guarantee zero-day detection.</li></ul></div>
      </div>
    </div>
    <div class="card" style="margin-top:16px"><h3 class="section-title">${icon('grid')}REST API reference</h3>
      <p class="small muted">All endpoints except <code>/api/health</code> require a signed-in session. State-changing requests must send the header <code>X-Requested-With: TrojanScan-AI</code>. Errors are JSON: <code>{"error": "...", "code": "...", "request_id": "..."}</code>.</p>
      <div id="apiDocs"></div></div>
    <div class="card" style="margin-top:16px"><h3 class="section-title">${icon('alert')}Troubleshooting</h3><ul class="clean small">
      <li><b>“ML model unavailable / incompatible”</b> — run <code>python ml/train_model.py</code> inside the virtual environment, then restart.</li>
      <li><b>Unsupported format (415)</b> — archives, PDFs, Office files and ELF binaries are deliberately refused instead of guessed.</li>
      <li><b>First scan of a new file is slow</b> — host antivirus inspects new files before they can be read; repeat scans are fast.</li>
      <li><b>“Cannot read file”</b> — host antivirus may have quarantined the upload, which itself suggests it is malicious.</li>
      <li><b>429 Too many requests</b> — rate limits protect the scanner; wait for the time shown and retry.</li></ul></div>`;

  view.querySelectorAll('input[name=theme]').forEach(r => r.addEventListener('change', () => {
    if (document.documentElement.dataset.theme !== r.value) ctx.toggleTheme();
  }));
  dataTable(view.querySelector('#apiDocs'), [
    { key: 0, label: 'Method', cls: 'mono nowrap' }, { key: 1, label: 'Endpoint', cls: 'mono' }, { key: 2, label: 'Purpose', sortable: false },
  ], API_DOCS);

  view.querySelector('#pwForm').addEventListener('submit', async e => {
    e.preventDefault();
    const fd = new FormData(e.target); const msg = view.querySelector('#pwMsg');
    try {
      await api('/auth/password', { method: 'POST', body: { current_password: fd.get('current_password'), new_password: fd.get('new_password') } });
      e.target.reset(); msg.innerHTML = ''; toast('Password updated', 'success');
    } catch (err) { msg.innerHTML = alertBox('error', `<p>${esc(err.message)}</p>`); }
  });

  if (!isAdmin) return;
  const usersHost = view.querySelector('#users');
  async function loadUsers() {
    const users = await api('/admin/users');
    if (!ctx.alive()) return;
    dataTable(usersHost, [
      { key: 'username', label: 'User' },
      { key: 'role', label: 'Role', render: u => `<select class="select" data-role="${u.id}" aria-label="Role for ${esc(u.username)}" style="width:auto">${['admin', 'analyst', 'viewer'].map(r => `<option ${r === u.role ? 'selected' : ''}>${r}</option>`).join('')}</select>` },
      { key: 'active', label: 'Status', render: u => `<button class="btn btn-sm ${u.active ? '' : 'btn-danger'}" data-toggle="${u.id}" data-active="${u.active}">${u.active ? 'Active' : 'Disabled'}</button>` },
      { key: 'last_login', label: 'Last sign-in', cls: 'nowrap muted', render: u => esc(u.last_login || '—') },
    ], users);
  }
  const patch = async (id, body) => {
    try { await api(`/admin/users/${id}`, { method: 'PATCH', body }); toast('User updated', 'success'); }
    catch (err) { toast(err.message, 'error'); }
    loadUsers();
  };
  usersHost.addEventListener('change', e => { const s = e.target.closest('[data-role]'); if (s) patch(s.dataset.role, { role: s.value }); });
  usersHost.addEventListener('click', e => { const b = e.target.closest('[data-toggle]'); if (b) patch(b.dataset.toggle, { active: b.dataset.active !== '1' }); });
  view.querySelector('#addUser').addEventListener('submit', async e => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      await api('/admin/users', { method: 'POST', body: Object.fromEntries(fd) });
      e.target.reset(); toast('User created', 'success'); loadUsers();
    } catch (err) { toast(err.message, 'error'); }
  });
  await loadUsers();
}
