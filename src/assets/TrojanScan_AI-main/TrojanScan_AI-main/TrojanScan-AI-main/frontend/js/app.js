// TrojanScan-AI single-page app: hash router, auth state, navigation and theme.
import { api, onUnauthorized } from './api.js';
import { $, esc, icon, toast, loading, errorState, alertBox } from './ui.js';
import * as landing from './pages/landing.js';
import * as auth from './pages/auth.js';
import * as dashboard from './pages/dashboard.js';
import * as scan from './pages/scan.js';
import * as result from './pages/result.js';
import * as history from './pages/history.js';
import * as insights from './pages/insights.js';
import * as reports from './pages/reports.js';
import * as model from './pages/model.js';
import * as settings from './pages/settings.js';

const ROUTES = {
  '': { page: landing, title: 'AI-Powered Malware Detection', public: true, chrome: false },
  login: { page: auth.login, title: 'Sign in', public: true, chrome: false },
  register: { page: auth.register, title: 'Create account', public: true, chrome: false },
  dashboard: { page: dashboard, title: 'Security Dashboard' },
  scan: { page: scan, title: 'Scan File', roles: ['admin', 'analyst'] },
  result: { page: result, title: 'Scan Result' },
  scans: { page: result, title: 'Scan Result', nav: 'result' },
  history: { page: history, title: 'Scan History' },
  insights: { page: insights, title: 'Threat Intelligence & Insights' },
  reports: { page: reports, title: 'Reports' },
  model: { page: model, title: 'Model Performance' },
  settings: { page: settings, title: 'Settings & Help' },
};
const NAV = [
  { section: 'Monitor' }, ['dashboard', 'Dashboard', 'dashboard'], ['scan', 'Scan File', 'upload'],
  ['result', 'Latest Result', 'result'], ['history', 'Scan History', 'history'],
  { section: 'Intelligence' }, ['insights', 'Threat Insights', 'radar'], ['reports', 'Reports', 'report'],
  ['model', 'Model Performance', 'chart'],
  { section: 'System' }, ['settings', 'Settings & Help', 'settings'],
];

const state = { user: null, me: null };
let renderToken = 0;

export const navigate = path => { location.hash = '#/' + path; };

function applyTheme(theme) {
  document.documentElement.dataset.theme = theme;
  localStorage.setItem('ts-theme', theme);
  $('#themeBtn').innerHTML = icon(theme === 'dark' ? 'sun' : 'moon');
  $('#themeBtn').setAttribute('aria-label', `Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`);
}
export const toggleTheme = () => applyTheme(document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark');

function drawNav(activeKey) {
  $('#nav').innerHTML = NAV.map(item => {
    if (item.section) return `<div class="nav-section">${esc(item.section)}</div>`;
    const [key, label, ic] = item;
    const r = ROUTES[key];
    if (r.roles && !r.roles.includes(state.user?.role)) return '';
    return `<a href="#/${key}" ${key === activeKey ? 'aria-current="page"' : ''}>${icon(ic)}<span>${esc(label)}</span></a>`;
  }).join('');
}

function drawUser() {
  const u = state.user;
  $('#userChip').innerHTML = u ? `${icon('lock', 15)}<span><b>${esc(u.username)}</b> <span class="role">· ${esc(u.role)}</span></span>` : '';
}

function setMenu(open) {
  $('#sidebar').classList.toggle('open', open);
  $('#scrim').hidden = !open;
  $('#menuBtn').setAttribute('aria-expanded', String(open));
}

export function setUser(user) { state.user = user; drawUser(); }

async function route() {
  const token = ++renderToken;
  const parts = location.hash.replace(/^#\/?/, '').split('/');
  const key = parts[0] || '';
  const r = ROUTES[key];
  const main = $('#main');
  setMenu(false);
  if (!r) { navigate(state.user ? 'dashboard' : ''); return; }
  if (!r.public && !state.user) { sessionStorage.setItem('ts-next', location.hash); navigate('login'); return; }
  if ((key === 'login' || key === 'register') && state.user) { navigate('dashboard'); return; }

  const chrome = r.chrome !== false;
  $('#sidebar').hidden = !chrome; $('#topbar').hidden = !chrome;
  document.title = `${r.title} · TrojanScan-AI`;
  $('#pageTitle').textContent = r.title;
  if (chrome) drawNav(r.nav || key);

  const view = document.createElement('div');
  main.replaceChildren(view);
  main.style.animation = 'none'; void main.offsetWidth; main.style.animation = '';
  if (r.roles && !r.roles.includes(state.user?.role)) {
    view.innerHTML = alertBox('warn', `<p><b>Access restricted.</b> Your role (${esc(state.user.role)}) cannot use this page. Ask an administrator for analyst access.</p>`);
    return;
  }
  view.innerHTML = loading();
  try {
    await r.page.render(view, { user: state.user, me: state.me, params: parts.slice(1), navigate, setUser, toggleTheme,
      refreshMe, alive: () => token === renderToken });
  } catch (err) {
    if (token !== renderToken) return;
    view.innerHTML = errorState(err, 'retryRoute');
    view.querySelector('#retryRoute')?.addEventListener('click', route);
  }
  if (token === renderToken && chrome) main.focus({ preventScroll: true });
}

async function boot() {
  applyTheme(localStorage.getItem('ts-theme') || (matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark'));
  $('#menuBtn').innerHTML = icon('menu');
  $('#themeBtn').addEventListener('click', toggleTheme);
  $('#menuBtn').addEventListener('click', () => setMenu(!$('#sidebar').classList.contains('open')));
  $('#scrim').addEventListener('click', () => setMenu(false));
  document.addEventListener('keydown', e => { if (e.key === 'Escape') setMenu(false); });
  $('#logoutBtn').addEventListener('click', async () => {
    try { await api('/auth/logout', { method: 'POST' }); } catch { /* session may already be gone */ }
    setUser(null); toast('Signed out', 'success'); navigate('login');
  });
  onUnauthorized(() => {
    if (!state.user) return;
    setUser(null); toast('Your session has expired. Please sign in again.', 'warn');
    sessionStorage.setItem('ts-next', location.hash); navigate('login');
  });
  try {
    state.me = await api('/auth/me');
    setUser(state.me.user);
  } catch (err) {
    $('#main').innerHTML = errorState(err);
    return;
  }
  window.addEventListener('hashchange', route);
  route();
}

export function refreshMe() { return api('/auth/me').then(me => { state.me = me; setUser(me.user); return me; }); }

boot();
