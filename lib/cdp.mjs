// Minimal Chrome DevTools Protocol client — zero dependencies (Node >= 22 global WebSocket).
import { spawn } from 'node:child_process';
import { setTimeout as sleep } from 'node:timers/promises';
import fs from 'node:fs';
import path from 'node:path';

export class CDP {
  constructor(wsUrl) {
    this.wsUrl = wsUrl;
    this.ws = null;
    this.nextId = 1;
    this.pending = new Map();
    this.handlers = new Map();
  }

  connect() {
    return new Promise((resolve, reject) => {
      const ws = new WebSocket(this.wsUrl);
      this.ws = ws;
      const timer = setTimeout(() => reject(new Error('CDP connect timeout')), 15000);
      ws.addEventListener('open', () => { clearTimeout(timer); resolve(this); });
      ws.addEventListener('error', (e) => { clearTimeout(timer); reject(new Error('CDP socket error: ' + (e?.message ?? 'unknown'))); });
      ws.addEventListener('close', () => {
        for (const [, p] of this.pending) p.reject(new Error('CDP socket closed'));
        this.pending.clear();
      });
      ws.addEventListener('message', (ev) => {
        let msg;
        try { msg = JSON.parse(typeof ev.data === 'string' ? ev.data : Buffer.from(ev.data).toString('utf8')); }
        catch { return; }
        if (msg.id && this.pending.has(msg.id)) {
          const p = this.pending.get(msg.id);
          this.pending.delete(msg.id);
          if (msg.error) p.reject(new Error(msg.error.message + ' (' + msg.error.code + ')'));
          else p.resolve(msg.result);
          return;
        }
        if (msg.method) {
          const list = this.handlers.get(msg.method);
          if (list) for (const fn of list) { try { fn(msg.params); } catch {} }
        }
      });
    });
  }

  on(method, fn) {
    if (!this.handlers.has(method)) this.handlers.set(method, []);
    this.handlers.get(method).push(fn);
    return () => {
      const l = this.handlers.get(method) ?? [];
      const i = l.indexOf(fn);
      if (i >= 0) l.splice(i, 1);
    };
  }

  send(method, params = {}, timeoutMs = 60000) {
    if (!this.ws || this.ws.readyState !== 1) return Promise.reject(new Error('CDP not connected'));
    const id = this.nextId++;
    const payload = JSON.stringify({ id, method, params });
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error('CDP timeout: ' + method));
      }, timeoutMs);
      this.pending.set(id, {
        resolve: (v) => { clearTimeout(timer); resolve(v); },
        reject: (e) => { clearTimeout(timer); reject(e); },
      });
      this.ws.send(payload);
    });
  }

  async evaluate(expression, { awaitPromise = true, returnByValue = true, timeoutMs = 60000 } = {}) {
    const r = await this.send('Runtime.evaluate', {
      expression, awaitPromise, returnByValue, userGesture: true,
    }, timeoutMs);
    if (r.exceptionDetails) {
      const d = r.exceptionDetails;
      throw new Error('page exception: ' + (d.exception?.description ?? d.text ?? 'unknown'));
    }
    return r.result?.value;
  }

  close() {
    try { this.ws?.close(); } catch {}
    this.ws = null;
  }
}

async function httpJson(url, timeoutMs = 3000) {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const res = await fetch(url, { signal: ctrl.signal });
    if (!res.ok) throw new Error('HTTP ' + res.status);
    return await res.json();
  } finally { clearTimeout(t); }
}

export async function waitForDevtools(port, timeoutMs = 30000) {
  const deadline = Date.now() + timeoutMs;
  let lastErr;
  while (Date.now() < deadline) {
    try { return await httpJson('http://127.0.0.1:' + port + '/json/version'); }
    catch (e) { lastErr = e; await sleep(250); }
  }
  throw new Error('DevTools endpoint not reachable on port ' + port + ': ' + lastErr?.message);
}

export function findChrome(explicit) {
  if (explicit && fs.existsSync(explicit)) return explicit;
  const candidates = [
    process.env.CHROME_PATH,
    'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
    'C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe',
    path.join(process.env.LOCALAPPDATA ?? '', 'Google\\Chrome\\Application\\chrome.exe'),
    'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
    'C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe',
    '/usr/bin/google-chrome', '/usr/bin/chromium', '/usr/bin/chromium-browser',
    '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
  ].filter(Boolean);
  for (const c of candidates) { try { if (fs.existsSync(c)) return c; } catch {} }
  throw new Error('Chrome/Edge not found. Set CHROME_PATH or config.chromePath.');
}

export async function launchChrome({ chromePath, userDataDir, port = 9222, headless = false, windowSize = '1280,900', extraArgs = [] }) {
  const exe = findChrome(chromePath);
  fs.mkdirSync(userDataDir, { recursive: true });

  // Reuse an already-running instance on this profile/port.
  try {
    await waitForDevtools(port, 1200);
    return { exe, port, reused: true, proc: null };
  } catch {}

  const args = [
    '--remote-debugging-port=' + port,
    '--user-data-dir=' + userDataDir,
    '--no-first-run',
    '--no-default-browser-check',
    '--disable-blink-features=AutomationControlled',
    '--disable-features=Translate,MediaRouter,OptimizationHints',
    '--disable-background-timer-throttling',
    '--disable-backgrounding-occluded-windows',
    '--disable-renderer-backgrounding',
    '--disable-ipc-flooding-protection',
    '--window-size=' + windowSize,
    '--lang=en-US',
    ...(headless ? ['--headless=new', '--hide-scrollbars', '--mute-audio'] : []),
    ...extraArgs,
    'about:blank',
  ];

  const proc = spawn(exe, args, { detached: true, stdio: 'ignore', windowsHide: false });
  proc.on('error', () => {});
  proc.unref();
  await waitForDevtools(port, 45000);
  return { exe, port, reused: false, proc };
}

export async function listTargets(port) {
  return await httpJson('http://127.0.0.1:' + port + '/json/list');
}

export async function openPage(port, url = 'about:blank') {
  const created = await httpJson('http://127.0.0.1:' + port + '/json/new?' + encodeURIComponent(url), 10000)
    .catch(async () => {
      // Newer Chrome requires PUT for /json/new.
      const res = await fetch('http://127.0.0.1:' + port + '/json/new?' + encodeURIComponent(url), { method: 'PUT' });
      return await res.json();
    });
  return created;
}

export async function connectToPage(port, { urlHint = 'chatgpt.com', createIfMissing = true } = {}) {
  const targets = (await listTargets(port)).filter((t) => t.type === 'page');
  // Prefer a tab already on the target origin; otherwise reuse the first existing
  // page tab so we do not accumulate blank tabs across restarts.
  let target = targets.find((t) => (t.url ?? '').includes(urlHint)) ?? targets[0];
  if (!target && createIfMissing) {
    const created = await openPage(port, 'about:blank');
    target = created;
  }
  if (!target) throw new Error('No page target available');
  const cdp = new CDP(target.webSocketDebuggerUrl);
  await cdp.connect();
  return { cdp, target };
}
