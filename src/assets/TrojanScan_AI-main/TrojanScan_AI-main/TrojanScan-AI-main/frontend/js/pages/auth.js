import { api } from '../api.js';
import { esc, icon, toast, alertBox } from '../ui.js';

function shell(title, sub, body) {
  return `<div class="auth-wrap"><div class="card auth-card">
    <a class="brand" href="#/"><span class="brand-logo" aria-hidden="true"></span><span><strong>TrojanScan</strong><em>-AI</em><small>Intelligent Malware Detection</small></span></a>
    <h2 class="center">${esc(title)}</h2><p class="muted center small">${esc(sub)}</p>${body}</div></div>`;
}

function bindForm(view, path, ctx, buildBody, successMsg) {
  const form = view.querySelector('form');
  const msg = view.querySelector('#authMsg');
  form.addEventListener('submit', async e => {
    e.preventDefault();
    const btn = form.querySelector('button[type=submit]');
    msg.innerHTML = '';
    const body = buildBody(new FormData(form));
    if (body.error) { msg.innerHTML = alertBox('error', `<p>${esc(body.error)}</p>`); return; }
    btn.disabled = true; btn.textContent = 'Please wait…';
    try {
      const res = await api(path, { method: 'POST', body });
      ctx.setUser(res.user);
      await ctx.refreshMe();
      toast(successMsg(res.user), 'success');
      const next = sessionStorage.getItem('ts-next');
      sessionStorage.removeItem('ts-next');
      location.hash = next && !next.includes('login') && !next.includes('register') ? next : '#/dashboard';
    } catch (err) {
      msg.innerHTML = alertBox('error', `<p>${esc(err.message)}</p>`);
      btn.disabled = false; btn.textContent = form.dataset.label;
    }
  });
}

export const login = {
  async render(view, ctx) {
    const reg = ctx.me?.registration_open;
    view.innerHTML = shell('Sign in', 'Access the security dashboard', `
      <form novalidate data-label="Sign in">
        <div class="field"><label for="u">Username</label><input class="input" id="u" name="username" autocomplete="username" required autofocus></div>
        <div class="field"><label for="p">Password</label><input class="input" id="p" name="password" type="password" autocomplete="current-password" required></div>
        <div id="authMsg" aria-live="assertive"></div>
        <button class="btn btn-primary" type="submit" style="width:100%;margin-top:6px">Sign in</button>
      </form>
      <p class="center small muted" style="margin-top:14px">${reg ? `No account? <a href="#/register">${ctx.me.first_user ? 'Set up the administrator account' : 'Create one'}</a>` : 'Accounts are created by an administrator.'}</p>
      <p class="center small"><a href="#/">${icon('shield', 14)} About TrojanScan-AI</a></p>`);
    bindForm(view, '/auth/login', ctx, fd => {
      const username = fd.get('username').trim(); const password = fd.get('password');
      return !username || !password ? { error: 'Enter your username and password.' } : { username, password };
    }, u => `Welcome back, ${u.username}`);
  },
};

export const register = {
  async render(view, ctx) {
    if (!ctx.me?.registration_open) {
      view.innerHTML = shell('Registration closed', 'Self-registration is disabled on this server.',
        `${alertBox('info', '<p>Ask an administrator to create an account for you.</p>')}<p class="center" style="margin-top:12px"><a href="#/login">Back to sign in</a></p>`);
      return;
    }
    const first = ctx.me.first_user;
    view.innerHTML = shell(first ? 'Set up administrator' : 'Create account',
      first ? 'The first account becomes the administrator.' : 'New accounts receive the analyst role by default.', `
      <form novalidate data-label="Create account">
        <div class="field"><label for="u">Username</label><input class="input" id="u" name="username" autocomplete="username" required minlength="3" maxlength="32" pattern="[A-Za-z0-9_.\\-]{3,32}" autofocus>
          <span class="hint">3–32 characters: letters, digits, “.”, “_” or “-”.</span></div>
        <div class="field"><label for="p">Password</label><input class="input" id="p" name="password" type="password" autocomplete="new-password" required minlength="10">
          <span class="hint">At least 10 characters, mixing letters with digits or symbols.</span></div>
        <div class="field"><label for="p2">Confirm password</label><input class="input" id="p2" name="password2" type="password" autocomplete="new-password" required></div>
        <div id="authMsg" aria-live="assertive"></div>
        <button class="btn btn-primary" type="submit" style="width:100%;margin-top:6px">Create account</button>
      </form>
      <p class="center small muted" style="margin-top:14px">Already registered? <a href="#/login">Sign in</a></p>`);
    bindForm(view, '/auth/register', ctx, fd => {
      const username = fd.get('username').trim(); const password = fd.get('password');
      if (!/^[A-Za-z0-9_.-]{3,32}$/.test(username)) return { error: 'Username must be 3–32 letters, digits, “.”, “_” or “-”.' };
      if (password.length < 10) return { error: 'Password must be at least 10 characters.' };
      if (password !== fd.get('password2')) return { error: 'Passwords do not match.' };
      return { username, password };
    }, u => `Account created — signed in as ${u.username} (${u.role})`);
  },
};
