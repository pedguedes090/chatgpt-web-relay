// Chrome-shaped HTTP/2 request over node:http2, zero dependencies.
//
// chatgpt.com gates the sentinel/finalize hop on the HTTP/2 fingerprint of the connection
// that mints the chat-requirements token. undici presents
//   2:0;4:262144|458753|0|a,m,p,s
// while Chrome presents
//   1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p
// The settings below plus the pseudo-header order reproduce Chrome's Akamai fingerprint
// exactly (verified against tls.peet.ws: hash 52d84b11737d980aef856699f885ca86).
import http2 from 'node:http2';

const CHROME_SETTINGS = {
  headerTableSize: 65536,
  enablePush: false,
  initialWindowSize: 6291456,
  maxHeaderListSize: 262144,
};
const CHROME_LOCAL_WINDOW = 15728640;

// ---------------------------------------------------------------------------
// Connection ownership
// ---------------------------------------------------------------------------
// A connection is an identity, not a transport detail: the upstream binds the
// chatRequirementsToken to the connection that minted it. A process-wide session per
// origin therefore means every relay shares one identity, and any relay's close() or
// retry re-homes every other relay's in-flight turn onto a new connection.
//
//   scope 'relay'  (default) one connection per owner. Nothing else can see it or close it.
//   scope 'shared' one connection per origin, reference counted. It closes when the last
//                  lease is released. A retry retires it for new owners without touching
//                  the relays that still hold it.
const pool = new Map(); // key -> Conn, shared scope only
let connSeq = 0;

class Conn {
  constructor(origin, key, opts) {
    this.origin = origin;
    this.key = key;
    this.scope = opts.scope === 'shared' ? 'shared' : 'relay';
    this.id = ++connSeq;
    this.refs = 0;
    this.active = 0;
    this.closing = false;
    this.destroyed = false;
    this.retired = false;
    this.hardClosed = false;
    this.graceMs = opts.graceMs != null ? opts.graceMs : 10000;
    this.session = opts.prebuiltSocket
      ? http2.connect(origin, { settings: CHROME_SETTINGS, rejectUnauthorized: opts.rejectUnauthorized !== false, createConnection: () => opts.prebuiltSocket })
      : http2.connect(origin, { settings: CHROME_SETTINGS, rejectUnauthorized: opts.rejectUnauthorized !== false });
    this.session.on('connect', () => { try { this.session.setLocalWindowSize(CHROME_LOCAL_WINDOW); } catch (e) {} });
    this.session.on('error', () => { this._forget(); });
    this.session.on('close', () => { this.destroyed = true; this._forget(); });
  }

  // Identity-checked delete: an old session's close event must never evict its replacement.
  _forget() { if (this.scope === 'shared' && pool.get(this.key) === this) pool.delete(this.key); }

  request(url, opts = {}) {
    if (this.closing || this.destroyed) {
      const e = new Error('connection closed (scope=' + this.scope + ', id=' + this.id + '): ' + url);
      e.code = 'ERR_CONN_CLOSED';
      return Promise.reject(e);
    }
    const u = new URL(url);
    const timeoutMs = opts.timeoutMs || 120000;
    this.active++;
    return new Promise((resolve, reject) => {
      let settled = false;
      const done = (fn, v) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        this.active--;
        this._settle();
        fn(v);
      };
      const timer = setTimeout(() => done(reject, new Error('chromeH2Request timeout after ' + timeoutMs + 'ms: ' + u.pathname)), timeoutMs);

      const headers = {
        ':method': opts.method || 'GET',
        ':authority': u.host,
        ':scheme': u.protocol.replace(':', ''),
        ':path': u.pathname + u.search,
      };
      // node:http2 preserves insertion order, and Chrome's order is JS insertion order.
      for (const k of Object.keys(opts.headers || {})) {
        const key = String(k).toLowerCase();
        if (key.startsWith(':')) continue;
        headers[key] = opts.headers[k];
      }

      let req;
      try { req = this.session.request(headers); } catch (e) { return done(reject, e); }

      const chunks = [];
      let resHeaders = null;
      let ended = false;
      req.on('response', (h) => { resHeaders = h; });
      req.on('data', (d) => {
        chunks.push(d);
        if (typeof opts.onData === 'function') { try { opts.onData(d); } catch (e) {} }
      });
      req.on('end', () => {
        ended = true;
        // A hard close can still deliver a short 'end'; the flags are the truth.
        if (this.hardClosed || this.session.destroyed) {
          const e = new Error('connection destroyed before the response completed');
          e.code = 'ERR_STREAM_ABORTED';
          return done(reject, e);
        }
        done(resolve, { status: resHeaders && resHeaders[':status'], headers: resHeaders, body: Buffer.concat(chunks), connId: this.id });
      });
      req.on('error', (e) => done(reject, e));
      // A destroyed connection can end a stream without 'end'. Never report that truncated
      // body as a successful response.
      req.on('close', () => {
        if (ended) return;
        const e = new Error('stream closed before end (rstCode=' + req.rstCode + ')');
        e.code = 'ERR_STREAM_ABORTED';
        e.rstCode = req.rstCode;
        done(reject, e);
      });

      if (opts.body != null) req.write(opts.body);
      req.end();
    });
  }

  // Stop handing this connection to new owners without disturbing the ones that hold it.
  retire() {
    this.retired = true;
    this._forget();
    if (this.refs <= 0) this._beginClose();
  }

  // Hard stop: in-flight streams fail with ERR_STREAM_ABORTED. Only for close({ abort: true }).
  abort() {
    this.retired = true;
    this.hardClosed = true;
    this._forget();
    try { this.session.destroy(); } catch (e) {}
    this.destroyed = true;
  }

  release() {
    this.refs--;
    if (this.refs <= 0) this._beginClose();
  }

  _beginClose() {
    if (this.closing) return;
    this.closing = true;
    this._forget();
    // Graceful: GOAWAY now, existing streams finish, then the socket goes.
    try { this.session.close(); } catch (e) {}
    if (this.active === 0) { this.destroyed = true; return; }
    this.destroyTimer = setTimeout(() => {
      this.hardClosed = true;
      try { this.session.destroy(); } catch (e) {}
      this.destroyed = true;
    }, this.graceMs);
    if (this.destroyTimer.unref) this.destroyTimer.unref();
  }

  _settle() {
    if (!this.closing || this.active > 0 || this.destroyed) return;
    clearTimeout(this.destroyTimer);
    try { this.session.close(); } catch (e) {}
    this.destroyed = true;
  }
}

class Lease {
  constructor(conn) { this.conn = conn; this.released = false; this.id = conn.id; }
  get closed() { return this.conn.closing || this.conn.destroyed; }
  get retired() { return this.conn.retired; }
  get active() { return this.conn.active; }
  get refs() { return this.conn.refs; }
  get session() { return this.conn.session; }
  request(url, opts) { return this.conn.request(url, opts); }
  retire() { this.conn.retire(); }
  abort() { this.conn.abort(); }
  release() { if (this.released) return; this.released = true; this.conn.release(); }
}

// opts: { scope: 'relay'|'shared', rejectUnauthorized, graceMs }
export function acquireConnection(origin, opts = {}) {
  const key = origin + '|' + (opts.rejectUnauthorized === false ? 'insecure' : 'secure');
  const scope = opts.scope === 'shared' ? 'shared' : 'relay';
  if (scope === 'shared') {
    let c = pool.get(key);
    if (c && (c.closing || c.destroyed || c.retired)) { pool.delete(key); c = null; }
    if (!c) { c = new Conn(origin, key, { ...opts, scope }); pool.set(key, c); }
    c.refs++;
    return new Lease(c);
  }
  const c = new Conn(origin, key, { ...opts, scope });
  c.refs = 1;
  return new Lease(c);
}

// SOCKS-tunnelled lease (e.g. WARP). Async: the tunnel is established first, then h2 rides it.
export async function acquireConnectionViaSocks(origin, opts = {}) {
  const { socks5Connect } = await import('./socks5.mjs');
  const tls = await import('node:tls');
  const socksOpts = typeof opts.socks5 === 'object' ? opts.socks5 : { proxyPort: Number(opts.socks5) || 40000 };
  const raw = await socks5Connect({ host: new URL(origin).hostname, port: 443, ...socksOpts });
  // TLS rides INSIDE the tunnel (OpenSSL hello is fine here — only the finalize/mint hop
  // needs the Chrome ClientHello, and that path goes through tls-transport instead).
  const prebuilt = tls.connect({ socket: raw, servername: new URL(origin).hostname, ALPNProtocols: ['h2', 'http/1.1'], rejectUnauthorized: false });
  await new Promise((res, rej) => { prebuilt.once('secureConnect', res); prebuilt.once('error', rej); });
  const c = new Conn(origin, origin + '|socks', { ...opts, rejectUnauthorized: false, prebuiltSocket: prebuilt });
  c.refs = 1;
  return new Lease(c);
}

export function poolStats() {
  const out = [];
  for (const [key, c] of pool) out.push({ key, id: c.id, refs: c.refs, active: c.active, closing: c.closing, retired: c.retired });
  return out;
}

// Process-wide reset for tests and probes. Relays own their connections, so this only
// touches pooled (shared-scope) ones; a relay must never call it.
export function closeAllSessions() {
  for (const c of [...pool.values()]) { c.closing = true; c._forget(); try { c.session.close(); } catch (e) {} }
  pool.clear();
}

// Backwards-compatible single request: one lease for the duration of the call.
// Callers that make several requests on one identity should hold a lease instead:
//   const lease = acquireConnection(origin, { scope: 'relay' });
//   await lease.request(url, opts); ... lease.release();
// opts: { method, headers, body, rejectUnauthorized, timeoutMs, freshSession, onData }
export function chromeH2Request(url, opts = {}) {
  const origin = new URL(url).origin;
  const lease = acquireConnection(origin, {
    scope: opts.freshSession ? 'relay' : 'shared',
    rejectUnauthorized: opts.rejectUnauthorized,
  });
  return lease.request(url, opts).finally(() => lease.release());
}