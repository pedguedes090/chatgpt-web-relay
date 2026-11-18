// Pure-Node ChatGPT anonymous relay. No browser, no Chrome, no npm dependencies.
//
// The whole chain runs over node:http2 with Chrome's HTTP/2 fingerprint (lib/chrome-h2.mjs).
// That fingerprint is what gates the sentinel/finalize hop: a token minted over a non-Chrome
// HTTP/2 connection is refused upstream, while the same token minted over a Chrome-shaped
// connection is accepted and the turn then streams normally.
import crypto from 'node:crypto';
import { renderDil } from './dil-render.mjs';
import { StringDecoder } from 'node:string_decoder';
import { acquireConnection, acquireConnectionViaSocks } from './chrome-h2.mjs';
import { openChromeH2, loadTemplate } from './tls-transport.mjs';
import { buildConfig, makeP, solveProof } from './sentinel-gen.mjs';
import { runEnforcementVm } from './turnstile-vm.mjs';

const ORIGIN = 'https://chatgpt.com';
const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36';

// Exponential backoff with full jitter. 429 (rate limit) waits much longer than a
// transient 403, because the two mean different things upstream.
export function backoffDelay(attempt, kind, rand = Math.random) {
  const base = kind === 'quota' ? 20000 : kind === 'blocked' ? 120000 : 700;
  const cap = kind === 'quota' ? 600000 : kind === 'blocked' ? 900000 : 8000;
  const exp = Math.min(cap, base * Math.pow(2, attempt));
  return Math.round(exp * (0.5 + rand() * 0.5));
}

export function classifyError(err) {
  if (!err) return 'fatal';
  // The anonymous message limit is a QUOTA that stays tripped for minutes. Retrying it on a
  // 4 s backoff burns a full 6-request chain per attempt for nothing (measured: 1,280 rejected
  // turns in 180 s). It gets its own kind and a long cooldown.
  if (err.upstreamErrorCode === 'rate_limited' || /anonymous message limit/i.test(String(err.message || ''))) return 'quota';
  if (err.status === 429 || err.upstreamStatus === 429) return 'quota';
  // "Unusual activity" is a sticky identity block that outlives any short retry budget;
  // retrying it 350 ms later just burns the budget. It gets its own kind and a long floor.
  if (err.upstreamStatus === 403 && /unusual activity/i.test(String(err.message || ''))) return 'blocked';
  if (err.upstreamStatus === 403) return 'transient';
  if (err.status === 409) return 'stale_session';
  if (err.status === 502 || err.status === 503 || err.status === 504) return 'transient';
  if (err.code === 'ECONNRESET' || err.code === 'ECONNREFUSED' || err.code === 'ETIMEDOUT') return 'transient';
  if (/timeout/i.test(String(err.message))) return 'transient';
  return 'fatal';
}

// width/height are required for image attachments but no upload endpoint returns them,
// so the client must decode the header itself.
export function imageSize(buf) {
  if (!buf || buf.length < 24) return null;
  // PNG: IHDR is always the first chunk
  if (buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47) {
    return { format: 'png', width: buf.readUInt32BE(16), height: buf.readUInt32BE(20) };
  }
  // GIF: logical screen descriptor
  if (buf.toString('ascii', 0, 3) === 'GIF') {
    return { format: 'gif', width: buf.readUInt16LE(6), height: buf.readUInt16LE(8) };
  }
  // WebP (VP8 / VP8L / VP8X)
  if (buf.toString('ascii', 0, 4) === 'RIFF' && buf.toString('ascii', 8, 12) === 'WEBP') {
    const kind = buf.toString('ascii', 12, 16);
    if (kind === 'VP8X') return { format: 'webp', width: 1 + buf.readUIntLE(24, 3), height: 1 + buf.readUIntLE(27, 3) };
    if (kind === 'VP8L') {
      const b = buf.readUInt32LE(21);
      return { format: 'webp', width: (b & 0x3fff) + 1, height: ((b >> 14) & 0x3fff) + 1 };
    }
    if (kind === 'VP8 ') return { format: 'webp', width: buf.readUInt16LE(26) & 0x3fff, height: buf.readUInt16LE(28) & 0x3fff };
  }
  // JPEG: walk the segments to a Start-Of-Frame marker
  if (buf[0] === 0xff && buf[1] === 0xd8) {
    let i = 2;
    while (i + 9 < buf.length) {
      if (buf[i] !== 0xff) { i++; continue; }
      const m = buf[i + 1];
      const len = buf.readUInt16BE(i + 2);
      if (m >= 0xc0 && m <= 0xcf && m !== 0xc4 && m !== 0xc8 && m !== 0xcc) {
        return { format: 'jpeg', height: buf.readUInt16BE(i + 5), width: buf.readUInt16BE(i + 7) };
      }
      i += 2 + len;
    }
  }
  return null;
}

export class RelayError extends Error {
  constructor(message, info) {
    super(message);
    this.name = 'RelayError';
    Object.assign(this, info || {});
  }
}

export class AnonRelay {
  constructor(opts = {}) {
    this.ua = opts.userAgent || UA;
    this.timezone = opts.timezone || 'Asia/Saigon';
    this.timezoneOffsetMinutes = opts.timezoneOffsetMinutes != null ? opts.timezoneOffsetMinutes : -420;
    this.timeoutMs = opts.timeoutMs || 120000;
    // Connection ownership. A connection is an identity: the upstream binds the
    // chatRequirementsToken to the connection that minted it, so two relays must never
    // share one by accident and one relay's close() must never touch another's.
    //   'relay'  (default) this relay owns its own connection.
    //   'shared' every relay multiplexes over one reference-counted connection per origin.
    this.connectionScope = opts.connectionScope === 'shared' ? 'shared' : 'relay';
    this._lease = null;
    this._closed = false;
    // Optional: mint the chatRequirementsToken somewhere else (e.g. a real browser page).
    // The upstream binds that token to the connection that finalized it, so when the Node
    // connection is throttled this is the way to keep the turn working. Signature:
    //   finalizeHook(bodyObject) -> { status, token } | Promise<...>
    this.finalizeHook = typeof opts.finalizeHook === 'function' ? opts.finalizeHook : null;
    // A single browser page stalls the whole batch above ~8 concurrent finalize calls
    // (measured cliff between 8 and 16). Serialise the hook behind a small semaphore.
    this.finalizeConcurrency = opts.finalizeConcurrency || 8;
    this._finActive = 0;
    this._finQueue = [];
    // "rawtls" mints the token over a hand-rolled Chrome ClientHello (no browser).
    // "node" uses the normal Node TLS connection. A finalizeHook overrides both.
    this.finalizeTransport = opts.finalizeTransport || 'node';
    // The upstream throttles per IP on a sliding window: back-to-back turns 429 within ~1 s.
    // Pacing to >=8 s keeps a single identity clean (measured by two independent agents).
    this.minTurnIntervalMs = opts.minTurnIntervalMs != null ? opts.minTurnIntervalMs : 0;
    // Egress tunnel (e.g. Cloudflare WARP WarpProxy on 127.0.0.1:40000). Rides every hop
    // so the whole identity shares one egress IP. A count or {proxyPort} both work.
    this.socks5 = opts.socks5 || null;
    this._lastTurnEnd = 0;
    // Circuit breaker for the anonymous message quota. The upstream penalty is cumulative:
    // every refused turn extends the ban, so the only safe probe is a single half-open turn
    // after an exponentially growing wait.
    this._breakerUntil = 0;
    this.lastHops = {};
    this._breakerStrikes = 0;
    // Conversation continuity: the turn's "state" event returns the exact conversationState
    // string the next turn must send. Storing it is all that is needed — messages[] stays
    // empty because the server tracks history and only wants the pointer.
    this.conversationState = null;
    this.templatePath = opts.templatePath || null;
    this._tpl = null;
    this.cookies = new Map();
    this.affinity = null;
    this.workerVersion = null;
    this.workerOverride = null;
    this.sessionId = null;
    this.stats = { bootstraps: 0, turns: 0, retries: 0, lastBackoffMs: 0, hops: {} };
  }
  async _withFinalizeSlot(fn) {
    if (this._finActive >= this.finalizeConcurrency) {
      await new Promise((resolve) => this._finQueue.push(resolve));
    }
    this._finActive++;
    try { return await fn(); }
    finally {
      this._finActive--;
      const next = this._finQueue.shift();
      if (next) next();
    }
  }

  _hop(name, ms) {
    if (!this.stats.hops[name]) this.stats.hops[name] = [];
    this.stats.hops[name].push(ms);
    if (this.stats.hops[name].length > 200) this.stats.hops[name].shift();
    this.lastHops[name] = ms; // breakdown of the turn in flight / just finished
  }

  cookieHeader() {
    return [...this.cookies.entries()].map(([k, v]) => k + '=' + v).join('; ');
  }

  absorb(res) {
    const raw = res.headers && res.headers['set-cookie'];
    const list = Array.isArray(raw) ? raw : raw ? [raw] : [];
    for (const c of list) {
      const pair = String(c).split(';')[0];
      const i = pair.indexOf('=');
      if (i > 0) {
        this.cookies.set(pair.slice(0, i).trim(), pair.slice(i + 1).trim());
        // FIFO cap: a rotating origin could otherwise grow this without bound
        // (measured 364 entries / 6.8 KB of header after 120 turns).
        while (this.cookies.size > 64) {
          const oldest = this.cookies.keys().next().value;
          this.cookies.delete(oldest);
        }
      }
    }
  }

  // Chrome's header order is JS insertion order; node:http2 preserves it.
  baseHeaders() {
    return {
      'user-agent': this.ua,
      accept: '*/*',
      'accept-language': 'en-US,en;q=0.9',
      'sec-ch-ua': '"Not-A.Brand";v="99", "Google Chrome";v="157", "Chromium";v="157"',
      'sec-ch-ua-mobile': '?0',
      'sec-ch-ua-platform': '"Windows"',
      origin: ORIGIN,
      referer: ORIGIN + '/',
      'sec-fetch-site': 'same-origin',
      'sec-fetch-mode': 'cors',
      'sec-fetch-dest': 'empty',
      'OAI-Session-Id': this.sessionId,
      'x-web-mobile-document-renderer': 'octane',
      'X-Web-Mobile-Document-Worker-Version': this.workerVersion,
      'X-Web-Mobile-Conversation-Document-Affinity': this.affinity,
      'Cloudflare-Workers-Version-Overrides': this.workerOverride,
      cookie: this.cookieHeader(),
    };
  }

  // The lease this relay rides. Held from the first request until close()/resetConnection(),
  // so every hop of a turn -- including the prepare -> finalize pair -- uses one connection.
  async _connection() {
    if (this._closed) throw new RelayError('relay is closed', { step: 'connection' });
    if (this._lease && !this._lease.closed) return this._lease;   // retired still serves its holders
    if (this._lease) { this._lease.release(); this._lease = null; } // never drop a lease without releasing it
    this._lease = this.socks5
      ? await acquireConnectionViaSocks(ORIGIN, { scope: this.connectionScope, socks5: this.socks5 })
      : acquireConnection(ORIGIN, { scope: this.connectionScope });
    return this._lease;
  }

  // Drop only THIS relay's lease. fresh=true also retires the connection for new owners,
  // which is what a 409/429 retry wants; relays still holding it keep working.
  resetConnection(opts = {}) {
    if (!this._lease) return;
    if (opts.fresh) this._lease.retire();
    this._lease.release();
    this._lease = null;
  }

  async request(path, opts = {}) {
    const merged = { ...this.baseHeaders(), ...(opts.headers || {}) };
    const hopTimeout = opts.timeoutMs || this.timeoutMs;
    // Chrome's wire order: content-length is the FIRST regular header (right after the
    // pseudo-headers) and "priority: u=0, i" is the LAST header on every fetch/XHR.
    const headers = {};
    if (opts.body != null) headers['content-length'] = String(Buffer.byteLength(opts.body));
    for (const k of Object.keys(merged)) {
      if (k.toLowerCase() === 'content-length') continue;
      headers[k] = merged[k];
    }
    headers['priority'] = 'u=0, i';
    const res = await (await this._connection()).request(ORIGIN + path, {
      method: opts.method || 'POST',
      headers,
      body: opts.body,
      timeoutMs: hopTimeout,
      freshSession: opts.freshSession,
      onData: opts.onData,
    });
    this.absorb(res);
    return res;
  }

  async bootstrap() {
    const navHeaders = {
      'user-agent': this.ua,
      accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8',
      'accept-language': 'en-US,en;q=0.9',
      'sec-ch-ua': '"Not-A.Brand";v="99", "Google Chrome";v="157", "Chromium";v="157"',
      'sec-ch-ua-mobile': '?0',
      'sec-ch-ua-platform': '"Windows"',
      'sec-fetch-dest': 'document',
      'sec-fetch-mode': 'navigate',
      'sec-fetch-site': 'none',
      'sec-fetch-user': '?1',
      'upgrade-insecure-requests': '1',
    };
    // A datacenter IP that Cloudflare does not answer (tarpit) must fail FAST so the pool can
    // move to a healthy egress; 60s here used to leave a turn hanging for the whole budget.
    const bootMs = Math.min(20000, this.timeoutMs);
    // Go through request(): it merges the per-hop header set (including the Chrome
    // `priority` hint) and absorbs cookies. Calling the lease directly skipped those headers
    // and the edge answered 403 on some POPs — measured: 403 with the trimmed set, 200 with it.
    const res = await this.request('/', { method: 'GET', headers: navHeaders, timeoutMs: bootMs });
    this.absorb(res);
    const html = res.body.toString('utf8');
    const attr = (n) => {
      const m = html.match(new RegExp('data-' + n + '="([^"]+)"'));
      return m ? m[1].replace(/&quot;/g, '"') : null;
    };
    this.affinity = attr('conversation-document-affinity');
    this.workerVersion = attr('worker-version-id');
    this.workerOverride = attr('worker-version-override');
    if (!this.affinity) throw new RelayError('bootstrap: conversation-document-affinity not found (page layout changed?)', { step: 'bootstrap', status: res.status });
    const payload = JSON.parse(Buffer.from(this.affinity.split('.')[0], 'base64url').toString('utf8'));
    this.sessionId = payload.s;
    this.stats.bootstraps++;
    return { sessionId: this.sessionId, workerVersion: this.workerVersion };
  }

  // Upload an image and return the attachment descriptor the turn expects.
  // Three steps, all confirmed against the live app:
  //   1. POST /backend-anon/files            -> { upload_url, file_id }
  //   2. PUT  <upload_url>  raw bytes        -> 201 (Azure Blob; SAS expires in ~5 min)
  //   3. POST /backend-anon/files/process_upload_stream -> NDJSON started/file_ready/completed
  async uploadImage(buffer, opts = {}) {
    const name = opts.name || 'image.png';
    const mime = opts.mime || 'image/png';
    const size = buffer.length;
    if (!size) throw new RelayError('upload: empty file', { step: 'upload' });
    if (size > 536870912) throw new RelayError('upload: file too large (max 512 MiB)', { step: 'upload' });

    const tzOffsetMin = this.timezoneOffsetMinutes;
    const reqBody = JSON.stringify({
      client_resolved_mime_type: mime,
      entry_surface: 'chat_composer',
      file_name: name,
      file_size: size,
      mime_resolution_source: 'declared_mime',
      mime_type: mime,
      reset_rate_limits: false,
      selection_method: 'file_picker',
      timezone_offset_min: tzOffsetMin,
      use_case: 'multimodal',
    });
    const res = await this.request('/backend-anon/files', {
      headers: { 'content-type': 'application/json' },
      body: reqBody,
    });
    const info = JSON.parse(res.body.toString('utf8'));
    if (res.status !== 200 || info.status !== 'success' || !info.upload_url) {
      throw new RelayError('upload: /backend-anon/files failed: ' + JSON.stringify(info).slice(0, 200), { step: 'upload', status: res.status });
    }

    // Azure Blob PUT — a different origin, so plain fetch is fine here.
    const put = await fetch(info.upload_url, {
      method: 'PUT',
      headers: {
        'content-type': mime,
        'x-ms-blob-type': 'BlockBlob',
        'x-ms-version': '2020-04-08',
      },
      body: buffer,
    });
    if (put.status !== 201 && put.status !== 200) {
      throw new RelayError('upload: blob PUT failed: HTTP ' + put.status, { step: 'upload', status: put.status });
    }

    const procRes = await this.request('/backend-anon/files/process_upload_stream', {
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        entry_surface: 'chat_composer',
        file_id: info.file_id,
        file_name: name,
        index_for_retrieval: false,
        use_case: 'multimodal',
      }),
    });
    const procText = procRes.body.toString('utf8');
    if (!/file_ready|completed/.test(procText)) {
      throw new RelayError('upload: process_upload_stream did not report ready: ' + procText.slice(0, 200), { step: 'upload', status: procRes.status });
    }

    const dims = imageSize(buffer);
    return {
      fileId: info.file_id,
      name,
      mimeType: mime,
      size,
      width: opts.width || (dims ? dims.width : 0),
      height: opts.height || (dims ? dims.height : 0),
    };
  }

  // Drop the conversation so the next turn starts a new chat.
  newChat() { this.conversationState = null; }

  contextInfo() {
    return JSON.stringify({
      app_name: 'chatgpt.com', has_web_push_capabilities: true, is_dark_mode: false,
      web_push_notification_permission: 'default', page_height: 751, page_width: 1267,
      pixel_ratio: 1.25, screen_height: 1152, screen_width: 2048, time_since_loaded: 15,
    });
  }

  // True while the breaker is open. Callers can check this to fail fast instead of
  // spending a full 6-request chain on an identity that is known to be refused.
  get blockedUntil() { return this._breakerUntil > Date.now() ? this._breakerUntil : 0; }

  async ask(prompt, opts = {}) {
    const onDelta = typeof opts.onDelta === 'function' ? opts.onDelta : () => {};
    const retries = opts.retries != null ? opts.retries : 2;
    let lastErr = null;

    // gate BEFORE hop 1: a refused turn still costs ~4 requests and ~0.9 s
    if (this._breakerUntil > Date.now() && opts.ignoreBreaker !== true) {
      const wait = this._breakerUntil - Date.now();
      throw new RelayError('relay paused: anonymous message quota (retry in ' + Math.ceil(wait / 1000) + 's)', {
        step: 'preflight', kind: 'quota', upstreamStatus: 429, retryAfterMs: wait,
      });
    }

    for (let attempt = 0; attempt <= retries; attempt++) {
      if (this.minTurnIntervalMs > 0 && this._lastTurnEnd) {
        const wait = this.minTurnIntervalMs - (Date.now() - this._lastTurnEnd);
        if (wait > 0) await new Promise((r) => setTimeout(r, wait));
      }
      try {
        const result = await this._turn(prompt, onDelta, opts);
        this._lastTurnEnd = Date.now();
        this._breakerStrikes = 0;
        this._breakerUntil = 0;
        if (attempt > 0) this.stats.retries += attempt;
        return result;
      } catch (err) {
        this._lastTurnEnd = Date.now();
        lastErr = err;
        const kind = classifyError(err);
        // A sticky identity block or an exhausted quota is not worth retrying by default:
        // the wait is minutes and every attempt still spends the full request chain.
        const blocked = (kind === 'blocked' && opts.retryOnBlocked !== true)
          || (kind === 'quota' && opts.retryOnQuota !== true);
        if (kind === 'quota') {
          // open the breaker: 20s, doubling, capped at 300s
          this._breakerStrikes = Math.min(this._breakerStrikes + 1, 6); // 20,40,80,160,320,600 s
          this._breakerUntil = Date.now() + backoffDelay(this._breakerStrikes - 1, 'quota');
          if (err && typeof err === 'object') err.retryAfterMs = this._breakerUntil - Date.now();
        }
        if (kind === 'fatal' || blocked || attempt === retries) {
          if (err && typeof err === 'object') err.kind = kind;
          throw err;
        }
        const wait = err && err.retryAfterMs != null ? err.retryAfterMs : backoffDelay(attempt, kind);
        this.stats.retries++;
        this.stats.lastBackoffMs = wait;
        if (typeof opts.onRetry === 'function') {
          try { opts.onRetry({ attempt: attempt + 1, kind, waitMs: wait, error: err }); } catch (e) {}
        }
        // A stale session (409) or a rate limit needs a fresh connection; a transient
        // 403 also benefits from a new session because the token is single-use.
        // Replace only THIS relay's connection. closeAllSessions() here used to re-home
        // every other in-flight turn onto a new connection (measured: 13/43 turns).
        this.resetConnection({ fresh: true });
        await new Promise((r) => setTimeout(r, wait));
        try { await this.bootstrap(); } catch (e) { /* keep the original error */ }
      }
    }
    throw lastErr;
  }

  async _turn(prompt, onDelta, opts) {
    if (!this.affinity) await this.bootstrap();
    const attachments = Array.isArray(opts.attachments) ? opts.attachments.slice(0, 10) : [];
    // 180s is the budget for the WHOLE turn; a single stalled hop must give up far earlier.
    const hopTimeout = Math.min((opts && opts.timeoutMs) || this.timeoutMs, 45000);

    const ctx = this.contextInfo();
    // Continue the previous conversation when asked, otherwise start fresh.
    const state = (opts.keepConversation && this.conversationState)
      ? this.conversationState
      : JSON.stringify({ messages: [], parentMessageId: 'client-created-root', userMessageCount: 0 });

    // 1) conversation/prepare FIRST — the app issues it before the sentinel prepare resolves.
    // It is only awaited at step 6, so a failure in any earlier hop would otherwise leave an
    // unhandled rejection that terminates the process on Node 26. Attach a no-op handler now;
    // awaiting it later still surfaces the error.
    const cpPromise = this.request('/unauth-mweb/conversation/prepare?lightweight_authenticated=0', {
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        'x-web-mobile-prepare-state': 'none',
        'x-web-mobile-prepare-reason': 'context_change',
        'X-Web-Mobile-Conversation-Renderer': 'octane',
        'X-Web-Mobile-Conversation-Source': '2',
        'x-openai-beacon-google-auth': '1',
        'x-oai-turn-trace-id': crypto.randomUUID(),
      },
      body: new URLSearchParams({
        conversationRetryOwner: JSON.stringify({ mode: 'anonymous', sessionEpoch: null }),
        conversationState: state,
        clientContextualInfo: ctx,
        timezone: this.timezone,
        timezoneOffsetMinutes: String(this.timezoneOffsetMinutes),
      }).toString(),
      timeoutMs: hopTimeout,
    });
    cpPromise.catch(() => {});

    let _t = Date.now();
    // 2) sentinel prepare with a self-generated p
    const cfg = buildConfig({ userAgent: this.ua, sessionId: crypto.randomUUID() });
    const p = makeP(cfg);
    const prepRes = await this.request('/unauth-mweb/sentinel/chat-requirements/prepare', {
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ p }),
      timeoutMs: hopTimeout,
    });
    if (prepRes.status !== 200) throw new RelayError('sentinel prepare failed: HTTP ' + prepRes.status, { step: 'sentinel/prepare', status: prepRes.status });
    const prep = JSON.parse(prepRes.body.toString('utf8'));

    this._hop('sentinelPrepare', Date.now() - _t); _t = Date.now();
    // 3) proof of work
    const solved = solveProof(prep.proofofwork.seed, prep.proofofwork.difficulty, cfg);

    this._hop('pow', Date.now() - _t); _t = Date.now();
    // 4) turnstile token
    const turnstile = await runEnforcementVm(prep.turnstile.dx, p, { timeoutMs: 5000 });

    this._hop('turnstileVm', Date.now() - _t); _t = Date.now();
    // 5) finalize — the hop the upstream binds to the minting connection
    const finBody = { prepare_token: prep.prepare_token, proofofwork: solved.proof, turnstile };
    let fin;
    if (!this.finalizeHook && this.finalizeTransport === 'rawtls') {
      if (!this.templatePath) throw new RelayError('rawtls finalize needs templatePath', { step: 'sentinel/finalize' });
      if (!this._tpl) this._tpl = loadTemplate(this.templatePath);
      const bodyStr = JSON.stringify(finBody);
      const hdrs = { ...this.baseHeaders(), 'content-type': 'application/json', 'content-length': String(Buffer.byteLength(bodyStr)) };
      // The hand-rolled handshake occasionally gets a fatal decode_error (alert 0232) from the
      // edge — measured ~1 in 10 at tight spacing. One retry clears it.
      let client;
      for (let hsTry = 0; ; hsTry++) {
        // the mint must NOT ride the tunnel - raw TLS through WARP gets a HelloRetryRequest.
        try { ({ client } = await openChromeH2(ORIGIN, { tpl: this._tpl })); break; }
        catch (e) {
          if (hsTry >= 1) throw new RelayError('finalize (rawtls) handshake failed: ' + String(e.message).slice(0, 80), { step: 'sentinel/finalize' });
          await new Promise((r) => setTimeout(r, 250));
        }
      }
      try {
        const h = { ':method': 'POST', ':authority': 'chatgpt.com', ':scheme': 'https', ':path': '/unauth-mweb/sentinel/chat-requirements/finalize' };
        for (const k of Object.keys(hdrs)) h[k.toLowerCase()] = hdrs[k];
        const res = await new Promise((resolve, reject) => {
          const req = client.request(h);
          const chunks = [];
          let hd = null;
          req.on('response', (x) => { hd = x; });
          req.on('data', (d) => chunks.push(d));
          req.on('end', () => resolve({ status: hd && hd[':status'], body: Buffer.concat(chunks) }));
          req.on('error', reject);
          req.write(bodyStr);
          req.end();
        });
        if (res.status !== 200) throw new RelayError('finalize (rawtls) HTTP ' + res.status, { step: 'sentinel/finalize', status: res.status });
        fin = JSON.parse(res.body.toString('utf8'));
      } finally { try { client.close(); } catch (e) {} }
      if (!fin.token) throw new RelayError('finalize (rawtls) returned no token', { step: 'sentinel/finalize' });
    } else if (this.finalizeHook) {
      const hooked = await this._withFinalizeSlot(() => this.finalizeHook(finBody));
      if (!hooked || hooked.status !== 200 || !hooked.token) {
        throw new RelayError('finalize (hook) failed: ' + JSON.stringify(hooked).slice(0, 160), { step: 'sentinel/finalize', status: hooked && hooked.status });
      }
      fin = { token: hooked.token };
    } else {
      const finRes = await this.request('/unauth-mweb/sentinel/chat-requirements/finalize', {
        headers: { 'content-type': 'application/json' },
        timeoutMs: hopTimeout,
        body: JSON.stringify(finBody),
      });
      if (finRes.status !== 200) throw new RelayError('finalize failed: HTTP ' + finRes.status, { step: 'sentinel/finalize', status: finRes.status });
      fin = JSON.parse(finRes.body.toString('utf8'));
      if (!fin.token) throw new RelayError('finalize returned no token', { step: 'sentinel/finalize', status: finRes.status });
    }

    this._hop('finalize', Date.now() - _t); _t = Date.now();
    // 6) collect the conduit token from the prepare issued in step 1
    const cpRes = await cpPromise;
    if (cpRes.status !== 200) throw new RelayError('conversation/prepare failed: HTTP ' + cpRes.status, { step: 'conversation/prepare', status: cpRes.status });
    const cp = JSON.parse(cpRes.body.toString('utf8'));

    this._hop('convPrepare', Date.now() - _t); _t = Date.now();
    // 7) the turn
    let lineBuffer = '';
    // StringDecoder keeps multi-byte UTF-8 intact when a character straddles a chunk boundary;
    // chunk.toString('utf8') would corrupt it. The cap stops one unterminated line from
    // permanently raising the heap plateau (measured: a 4 MiB line cost ~37 MB of RSS).
    const decoder = new StringDecoder('utf8');
    const MAX_LINE = 1 << 20;
    const updPromise = this.request('/unauth-mweb/conversation/updates?lightweight_authenticated=0&operationId=' + crypto.randomUUID(), {
      timeoutMs: hopTimeout,
      onData: (chunk) => {
        lineBuffer += decoder.write(chunk);
        let i;
        while ((i = lineBuffer.indexOf('\n')) >= 0) {
          const line = lineBuffer.slice(0, i);
          lineBuffer = lineBuffer.slice(i + 1);
          consumeLine(line);
        }
        if (lineBuffer.length > MAX_LINE) lineBuffer = lineBuffer.slice(-MAX_LINE);
      },
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        accept: 'application/vnd.openai.conversation-source+ndjson',
        'x-openai-beacon-google-auth': '1',
        'X-Web-Mobile-Conversation-Source': '2',
        'x-oai-turn-trace-id': crypto.randomUUID(),
        'x-web-mobile-prepare-state': 'success',
        'X-Web-Mobile-Conversation-Renderer': 'octane',
        'X-Web-Mobile-Conversation-Stream-Protocol': '2',
        'x-conduit-token': cp.conduit_token,
      },
      body: new URLSearchParams({
        conversationState: state,
        messageMetadata: '',
        'oai-session-id': this.sessionId,
        imageAttachments: JSON.stringify(attachments.map((a) => ({
          fileId: a.fileId,
          height: a.height || 0,
          mimeType: a.mimeType,
          name: a.name,
          size: a.size,
          width: a.width || 0,
        }))),
        pendingImageUploads: '[]',
        prompt,
        clientContextualInfo: ctx,
        imageSaveData: 'off',
        imageEffectiveType: '4g',
        timezone: this.timezone,
        timezoneOffsetMinutes: String(this.timezoneOffsetMinutes),
        conversationRetryOwner: JSON.stringify({ mode: 'anonymous', sessionEpoch: null }),
        workOrigin: '', workModel: '', workEffort: '', workTier: '',
        assistantMessageId: 'pending-' + crypto.randomUUID(),
        userMessageId: crypto.randomUUID(),
        chatRequirementsToken: fin.token,
        proofToken: solved.proof,
        turnstileToken: turnstile,
        telemetryToken: '',
        timingToken: '[1,null]',
      }).toString(),
    });

    this.stats.turns++;
    this.lastHops = {};
    const _turnT0 = Date.now();
    let sawTerminal = false;
    let answer = '';
    let failure = null;
    let conversationId = null;
    const consumeLine = (line) => {
      if (!line.trim()) return;
      let ev;
      try { ev = JSON.parse(line); } catch (e) { return; }
      if (process.env.RELAY_DUMP === '1') {
        const nm = ev.type === 'content' ? ('RAW ' + JSON.stringify(ev)) : (ev.type + (ev.detail ? ':' + (ev.detail.kind || '') : ''));
        console.log('[ev] ' + nm);
      }
      if (ev.type === 'content') {
        // DIL widgets carry the answer in constants; render the tree instead of taking only
        // constants['0'] (which returned a fraction of the reply).
        if (ev.status === 'complete') sawTerminal = true;
        const s = (ev.dil && ev.dil.code) ? renderDil(ev.dil.code, ev.dil.constants) : (ev.fallbackMarkdown || ev.markdown || '');
        if (s && s.length >= answer.length) {
          const delta = s.slice(answer.length);
          answer = s;
          if (delta) onDelta(delta);
        }
      } else if (ev.type === 'control' && ev.detail) {
        if (ev.detail.kind === 'last-token-received' || ev.detail.kind === 'terminal-received') sawTerminal = true;
        if (ev.detail.conversationId) conversationId = ev.detail.conversationId;
        if (ev.detail.kind === 'failed') failure = ev.detail;
      } else if (ev.type === 'diagnostic') {
        // source_submission_unavailable carries the upstream status as a JSON string
        let p = ev.payload;
        if (typeof p === 'string') { try { p = JSON.parse(p); } catch (e) {} }
        if (p && p.status) {
          failure = failure || { kind: 'failed', upstreamHttpStatus: p.status, diagnosticKind: ev.kind };
        }
      } else if (ev.type === 'state' && ev.conversationState) {
        // the server hands back the state to use for the next turn
        this.conversationState = ev.conversationState;
      } else if (ev.type === 'gate' && ev.gate) {
        const g = ev.gate;
        if (g.kind === 'rate_limited' || g.body) {
          failure = failure || { kind: 'failed', upstreamHttpStatus: 429 };
          failure.gateBody = g.body;
          failure.gateKind = g.kind;
          failure.gateTitle = g.title;
        }
      }
    };
    // The turn request carries an onData hook, so lines are consumed as they arrive.
    const updRes = await updPromise;
    if (lineBuffer.trim()) consumeLine(lineBuffer);
    this._hop('updates', Date.now() - _t);
    if (failure) {
      const reason = (failure.responseError && failure.responseError.message)
        || failure.gateBody
        || failure.gateTitle
        || (failure.upstreamHttpStatus === 429 ? 'anonymous message limit reached' : 'unknown');
      throw new RelayError('turn refused upstream: ' + reason, {
        step: 'conversation/updates',
        status: updRes.status,
        upstreamStatus: failure.upstreamHttpStatus,
        upstreamErrorCode: failure.upstreamErrorCode || failure.gateKind || failure.diagnosticKind,
        retryable: !!(failure.responseError && failure.responseError.retryable),
      });
    }
    const _turnMs = Date.now() - _turnT0;
    if (_turnMs > 20000) {
      const parts = Object.entries(this.lastHops).map(([k, v]) => k + "=" + v + "ms").join(" ");
      console.log("[slow turn] total=" + _turnMs + "ms " + parts + " egress=" + (this.socks5 ? (this.socks5.proxyPort || "?") : "direct"));
    }
    if (!sawTerminal && answer) {
      console.log("[incomplete] stream closed without a terminal event after " + answer.length + " chars (egress " + (this.socks5 ? (this.socks5.proxyPort || "?") : "direct") + ")");
    }
    return { text: answer, conversationId, status: updRes.status, complete: sawTerminal || !answer };
  }

  close(opts = {}) {
    this._closed = true;
    if (opts.abort && this._lease) { this._lease.abort(); this._lease.release(); this._lease = null; return; }
    this.resetConnection();
  }
}