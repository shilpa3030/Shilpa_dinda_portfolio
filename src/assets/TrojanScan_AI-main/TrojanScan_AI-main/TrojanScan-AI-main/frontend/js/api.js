// Thin client for the TrojanScan-AI REST API. Every state-changing request carries the CSRF header.
const CSRF = { 'X-Requested-With': 'TrojanScan-AI' };
let unauthorizedHandler = () => {};

export class ApiError extends Error {
  constructor(message, status = 0, code = 'error') { super(message); this.status = status; this.code = code; }
}

export function onUnauthorized(fn) { unauthorizedHandler = fn; }

async function request(path, { method = 'GET', body, form } = {}) {
  const headers = { ...CSRF };
  let payload;
  if (form) payload = form;
  else if (body !== undefined) { headers['Content-Type'] = 'application/json'; payload = JSON.stringify(body); }
  let res;
  try {
    res = await fetch('/api' + path, { method, headers, body: payload, credentials: 'same-origin' });
  } catch {
    throw new ApiError('Cannot reach the TrojanScan-AI server. Check that it is running.', 0, 'network');
  }
  if (!res.ok) {
    const data = await res.json().catch(() => ({}));
    if (res.status === 401 && !path.startsWith('/auth/')) unauthorizedHandler();
    throw new ApiError(data.error || `Request failed (HTTP ${res.status})`, res.status, data.code);
  }
  return res;
}

export async function api(path, opts) { return (await request(path, opts)).json(); }

export async function apiList(path) {
  const res = await request(path);
  return { rows: await res.json(), total: Number(res.headers.get('X-Total-Count') || 0) };
}

export async function download(path, fallbackName) {
  const res = await request(path);
  const blob = await res.blob();
  const match = /filename="([^"]+)"/.exec(res.headers.get('Content-Disposition') || '');
  const url = URL.createObjectURL(blob);
  const a = Object.assign(document.createElement('a'), { href: url, download: match ? match[1] : fallbackName });
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

// XHR is used for uploads because fetch() has no upload-progress events.
export function uploadScan(file, onProgress) {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    const form = new FormData();
    form.append('file', file);
    xhr.open('POST', '/api/scan');
    xhr.setRequestHeader('X-Requested-With', 'TrojanScan-AI');
    xhr.upload.onprogress = e => { if (e.lengthComputable) onProgress('upload', e.loaded / e.total); };
    xhr.upload.onload = () => onProgress('analyse', 1);
    xhr.onerror = () => reject(new ApiError('Network error during upload. Check that the server is running.', 0, 'network'));
    xhr.onload = () => {
      let data = {};
      try { data = JSON.parse(xhr.responseText); } catch { /* non-JSON error page */ }
      if (xhr.status === 201) resolve(data);
      else {
        if (xhr.status === 401) unauthorizedHandler();
        reject(new ApiError(data.error || `Scan failed (HTTP ${xhr.status})`, xhr.status, data.code));
      }
    };
    xhr.send(form);
  });
}
