// lib/anon-client.mjs
//
// Zero-dependency (Node >= 22 global fetch) client for the anonymous ChatGPT
// web protocol at https://chatgpt.com/unauth-mweb/.
//
// It implements the full four-step flow captured from the real app:
//   1. GET  /                                            -> cookies + document affinity
//   2. POST /unauth-mweb/sentinel/chat-requirements/prepare
//   3. POST /unauth-mweb/conversation/prepare            -> conduit_token (60 s)
//   4. POST /unauth-mweb/sentinel/chat-requirements/finalize -> chatRequirementsToken
//   5. POST /unauth-mweb/conversation/updates            -> NDJSON stream
//
// Steps 2 and 4 work from plain Node. Steps 3 and 5 are gated by the
// server-minted, HMAC-signed "conversation document affinity" that the origin
// only honours for the client that rendered the document, so on a plain Node
// transport they answer 409 with
//   x-web-mobile-conversation-document-upgrade: required
// See research/protocol.md section 7 for the measurements. The class surfaces
// that as a typed error instead of pretending the turn succeeded.

import crypto from 'node:crypto';

const ORIGIN = 'https://chatgpt.com';
const UA =
  'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36';
const DEFAULT_WORKER_VERSION = '0702dfff-4baa-4bdd-8d0f-681005b98aa1';

export class AnonClientError extends Error {
  constructor(message, { status, body, headers } = {}) {
    super(message);
    this.name = 'AnonClientError';
    this.status = status;
    this.body = body;
    this.headers = headers;
  }
}

class CookieJar {
  constructor() {
    this.cookies = new Map();
  }
  absorb(res) {
    const list = typeof res.headers.getSetCookie === 'function' ? res.headers.getSetCookie() : [];
    for (const raw of list) {
      const [pair] = raw.split(';');
      const eq = pair.indexOf('=');
      if (eq < 0) continue;
      const name = pair.slice(0, eq).trim();
      const value = pair.slice(eq + 1).trim();
      if (!name) continue;
      if (/expires=Thu, 01 Jan 1970/i.test(raw) || /;\s*max-age=0\b/i.test(raw)) this.cookies.delete(name);
      else this.cookies.set(name, value);
    }
  }
  header() {
    return [...this.cookies.entries()].map(([k, v]) => k + '=' + v).join('; ');
  }
  get(name) {
    return this.cookies.get(name);
  }
  clear() {
    this.cookies.clear();
  }
}

function uuid() {
  return crypto.randomUUID();
}

function timezoneInfo() {
  const tz = Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';
  return { timezone: tz, timezoneOffsetMinutes: String(-new Date().getTimezoneOffset()) };
}

// The "p" field is base64 of an 8-byte header plus a sentinel-encoded telemetry
// array. The origin does not validate it strictly (a captured value replays
// fine), so a same-shape synthetic array is enough.
function buildP(workerVersion) {
  const arr = [
    new Date().toString(),
    Math.round(performance.now() * 1000) / 1000,
    1,
    UA,
    ORIGIN + '/unauth-mweb/scripts/legacy-hash-router-d41ab3332f6b.js',
    'prod-c1a3f628dede56e778961b4eadb29bafa7653fe2',
    'en-US',
    'en-US,en',
    0.5,
    'hidden\u2248[object HID]',
    'location',
    'onscrollsnapchanging',
    828,
    uuid(),
    '',
    20,
    Date.now(),
    0, 0, 0, 0, 0, 0, 0,
  ];
  const header = Buffer.from([0x80, 0x00, 0x00, 0x00, 0x00, 0x96, 0xcc, 0xcc]);
  return Buffer.concat([header, Buffer.from('\x00' + JSON.stringify(arr), 'utf8')]).toString('base64');
}

function clientContextualInfo(timeSinceLoaded) {
  return {
    app_name: 'chatgpt.com',
    has_web_push_capabilities: true,
    is_dark_mode: false,
    web_push_notification_permission: 'default',
    page_height: 831,
    page_width: 1267,
    pixel_ratio: 1.25,
    screen_height: 1152,
    screen_width: 2048,
    time_since_loaded: timeSinceLoaded,
  };
}

// Pull the assistant text out of one NDJSON event. Text lives in
// dil.constants["0"]; fall back to markdown fields.
function textOf(ev) {
  if (!ev || ev.type !== 'content') return null;
  const dil = ev.dil;
  if (dil && dil.constants) {
    const c = dil.constants;
    const v = Array.isArray(c) ? c[0] : c['0'];
    if (typeof v === 'string') return v;
  }
  if (typeof ev.fallbackMarkdown === 'string' && ev.fallbackMarkdown) return ev.fallbackMarkdown;
  if (typeof ev.markdown === 'string' && ev.markdown) return ev.markdown;
  return null;
}

export class AnonClient {
  constructor(options = {}) {
    this.origin = options.origin || ORIGIN;
    this.jar = new CookieJar();
    this.sessionId = uuid();
    this.workerVersion = options.workerVersion || DEFAULT_WORKER_VERSION;
    this.affinity = null;
    this.conversationState = null;
    this.conversationId = null;
    this.conduitToken = null;
    this.conduitIssuedAt = 0;
    this.chatRequirementsToken = null;
    this.chatRequirementsExpiresAt = 0;
    this.prepareToken = null;
    this.turnTraceId = null;
    this._abort = null;
    this._lastError = null;
    this.challenges = null;
  }

  // ---------------------------------------------------------------- headers
  _baseHeaders(kind) {
    const h = {
      'user-agent': UA,
      'accept-language': 'en-US,en;q=0.9',
      'sec-ch-ua': '"Not-A.Brand";v="99", "Google Chrome";v="157", "Chromium";v="157"',
      'sec-ch-ua-mobile': '?0',
      'sec-ch-ua-platform': '"Windows"',
    };
    if (kind === 'document') {
      Object.assign(h, {
        accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8',
        'sec-fetch-dest': 'document',
        'sec-fetch-mode': 'navigate',
        'sec-fetch-site': 'none',
        'sec-fetch-user': '?1',
        'upgrade-insecure-requests': '1',
      });
    } else {
      Object.assign(h, {
        accept: '*/*',
        origin: this.origin,
        referer: this.origin + '/',
        'sec-fetch-dest': 'empty',
        'sec-fetch-mode': 'cors',
        'sec-fetch-site': 'same-origin',
      });
    }
    return h;
  }

  _apiHeaders(extra) {
    const h = this._baseHeaders('api');
    Object.assign(h, {
      'x-web-mobile-document-renderer': 'octane',
      'X-Web-Mobile-Document-Worker-Version': this.workerVersion,
      'Cloudflare-Workers-Version-Overrides': 'web-mobile-prod="' + this.workerVersion + '"',
      'OAI-Session-Id': this.sessionId,
      'OAI-Echo-Logs': '',
    });
    if (this.affinity) h['X-Web-Mobile-Conversation-Document-Affinity'] = this.affinity;
    const cookie = this.jar.header();
    if (cookie) h.cookie = cookie;
    return Object.assign(h, extra || {});
  }

  // ---------------------------------------------------------------- session
  async newSession() {
    this.jar.clear();
    this.conversationState = null;
    this.conversationId = null;
    this.conduitToken = null;
    this.chatRequirementsToken = null;

    // 1. document
    const docRes = await fetch(this.origin + '/', { headers: this._baseHeaders('document'), redirect: 'follow' });
    this.jar.absorb(docRes);
    const html = await docRes.text();
    if (docRes.status !== 200) {
      throw new AnonClientError('document fetch failed', { status: docRes.status, body: html.slice(0, 400) });
    }
    const aff = (html.match(/data-conversation-document-affinity="([^"]+)"/) || [])[1] || null;
    const wv = (html.match(/data-worker-version-id="([^"]+)"/) || [])[1] || null;
    if (wv) this.workerVersion = wv;
    this.affinity = aff;
    if (aff) {
      // The affinity payload carries the session id the server expects.
      try {
        const payload = JSON.parse(Buffer.from(aff.split('.')[0], 'base64url').toString('utf8'));
        if (payload && typeof payload.s === 'string') this.sessionId = payload.s;
      } catch {}
    }

    // 2. sentinel prepare
    await this._sentinelPrepare();
    // 3. conversation prepare (may 409 on a non-browser transport)
    await this._conversationPrepare();
    // 4. sentinel finalize
    await this._sentinelFinalize();
    return this;
  }

  async _sentinelPrepare() {
    const res = await fetch(this.origin + '/unauth-mweb/sentinel/chat-requirements/prepare', {
      method: 'POST',
      headers: this._apiHeaders({ 'content-type': 'application/json', accept: 'application/json' }),
      body: JSON.stringify({ p: buildP(this.workerVersion) }),
    });
    this.jar.absorb(res);
    const body = await res.text();
    if (res.status !== 200) {
      throw new AnonClientError('sentinel prepare failed', { status: res.status, body: body.slice(0, 400) });
    }
    const json = JSON.parse(body);
    this.prepareToken = json.prepare_token;
    // The origin answers risk-adaptively: a trusted client gets persona +
    // prepare_token only, a flagged client also gets turnstile / proofofwork /
    // so challenge descriptors.
    this.challenges = {
      turnstile: !!(json.turnstile && json.turnstile.required),
      proofofwork: json.proofofwork && json.proofofwork.required ? json.proofofwork : null,
      so: !!(json.so && json.so.required),
    };
    return json;
  }

  _conversationStateForRequest() {
    if (this.conversationState) return this.conversationState;
    return { messages: [], parentMessageId: 'client-created-root', userMessageCount: 0 };
  }

  async _conversationPrepare() {
    const { timezone, timezoneOffsetMinutes } = timezoneInfo();
    const form = new URLSearchParams({
      conversationRetryOwner: JSON.stringify({ mode: 'anonymous', sessionEpoch: null }),
      conversationState: JSON.stringify(this._conversationStateForRequest()),
      clientContextualInfo: JSON.stringify(clientContextualInfo(0)),
      timezone,
      timezoneOffsetMinutes,
    });
    const res = await fetch(this.origin + '/unauth-mweb/conversation/prepare?lightweight_authenticated=0', {
      method: 'POST',
      headers: this._apiHeaders({
        'content-type': 'application/x-www-form-urlencoded;charset=UTF-8',
        'x-web-mobile-prepare-reason': 'context_change',
        'x-web-mobile-prepare-state': 'none',
        'X-Web-Mobile-Conversation-Source': '2',
        'X-Web-Mobile-Conversation-Renderer': 'octane',
        'x-openai-beacon-google-auth': '1',
        'x-oai-turn-trace-id': (this.turnTraceId = uuid()),
      }),
      body: form.toString(),
    });
    const body = await res.text();
    if (res.status !== 200) {
      const upgrade = res.headers.get('x-web-mobile-conversation-document-upgrade');
      const err = new AnonClientError(
        'conversation prepare failed: HTTP ' + res.status + (upgrade ? ' (document upgrade: ' + upgrade + ')' : '') + ' ' + body.slice(0, 200),
        { status: res.status, body, headers: Object.fromEntries(res.headers) },
      );
      err.documentUpgrade = upgrade;
      err.challenges = this.challenges;
      this._lastError = err;
      throw err;
    }
    const json = JSON.parse(body);
    this.conduitToken = json.conduit_token;
    this.conduitIssuedAt = Date.now();
    return json;
  }

  async _sentinelFinalize() {
    const res = await fetch(this.origin + '/unauth-mweb/sentinel/chat-requirements/finalize', {
      method: 'POST',
      headers: this._apiHeaders({ 'content-type': 'application/json', accept: 'application/json' }),
      body: JSON.stringify({ prepare_token: this.prepareToken, proofofwork: '', turnstile: '' }),
    });
    this.jar.absorb(res);
    const body = await res.text();
    if (res.status !== 200) {
      throw new AnonClientError('sentinel finalize failed', { status: res.status, body: body.slice(0, 400) });
    }
    const json = JSON.parse(body);
    this.chatRequirementsToken = json.token;
    this.chatRequirementsExpiresAt = Date.now() + Number(json.expire_after || 0) * 1000;
    return json;
  }

  async _ensureConduit() {
    // conduit_token is a 60 s JWT; refresh well before it expires.
    if (this.conduitToken && Date.now() - this.conduitIssuedAt < 45000) return;
    await this._conversationPrepare();
  }

  async _ensureRequirements() {
    if (this.chatRequirementsToken && Date.now() < this.chatRequirementsExpiresAt - 30000) return;
    await this._sentinelPrepare();
    await this._sentinelFinalize();
  }

  // ---------------------------------------------------------------- turn
  async send(prompt, options = {}) {
    const onDelta = typeof options.onDelta === 'function' ? options.onDelta : () => {};
    const timeoutMs = options.timeoutMs || 180000;

    await this._ensureRequirements();
    await this._ensureConduit();

    const { timezone, timezoneOffsetMinutes } = timezoneInfo();
    const userMessageId = uuid();
    const assistantMessageId = 'pending-' + uuid();
    const operationId = uuid();

    const form = new URLSearchParams();
    form.set('conversationState', JSON.stringify(this._conversationStateForRequest()));
    form.set('messageMetadata', '');
    form.set('oai-session-id', this.sessionId);
    form.set('imageAttachments', '[]');
    form.set('pendingImageUploads', '[]');
    form.set('prompt', prompt);
    form.set('clientContextualInfo', JSON.stringify(clientContextualInfo(2)));
    form.set('imageSaveData', 'off');
    form.set('imageEffectiveType', '4g');
    form.set('timezone', timezone);
    form.set('timezoneOffsetMinutes', timezoneOffsetMinutes);
    form.set('conversationRetryOwner', JSON.stringify({ mode: 'anonymous', sessionEpoch: null }));
    form.set('workOrigin', '');
    form.set('workModel', '');
    form.set('workEffort', '');
    form.set('workTier', '');
    form.set('assistantMessageId', assistantMessageId);
    form.set('userMessageId', userMessageId);
    form.set('chatRequirementsToken', this.chatRequirementsToken);
    form.set('proofToken', '');
    form.set('turnstileToken', '');
    form.set('telemetryToken', '');
    form.set('timingToken', '[1,null]');

    const controller = new AbortController();
    this._abort = controller;
    const timer = setTimeout(() => controller.abort(), timeoutMs);

    let res;
    try {
      res = await fetch(
        this.origin + '/unauth-mweb/conversation/updates?lightweight_authenticated=0&operationId=' + operationId,
        {
          method: 'POST',
          headers: this._apiHeaders({
            accept: 'application/vnd.openai.conversation-source+ndjson',
            'content-type': 'application/x-www-form-urlencoded;charset=UTF-8',
            'x-conduit-token': this.conduitToken || '',
            'x-openai-beacon-google-auth': '1',
            'X-Web-Mobile-Conversation-Source': '2',
            'X-Web-Mobile-Conversation-Renderer': 'octane',
            'X-Web-Mobile-Conversation-Stream-Protocol': '2',
            'x-web-mobile-prepare-state': 'success',
            'x-oai-turn-trace-id': (this.turnTraceId = uuid()),
          }),
          body: form.toString(),
          signal: controller.signal,
        },
      );
    } finally {
      clearTimeout(timer);
      this._abort = null;
    }

    if (res.status !== 200) {
      const body = await res.text().catch(() => '');
      const upgrade = res.headers.get('x-web-mobile-conversation-document-upgrade');
      const err = new AnonClientError(
        'conversation updates failed: HTTP ' + res.status + (upgrade ? ' (document upgrade: ' + upgrade + ')' : '') + ' ' + body.slice(0, 200),
        { status: res.status, body, headers: Object.fromEntries(res.headers) },
      );
      err.documentUpgrade = upgrade;
      err.challenges = this.challenges;
      this._lastError = err;
      throw err;
    }

    // ---- stream the NDJSON
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';
    let emitted = '';
    let finalText = '';
    let ended = false;
    const diagnostics = [];
    const byMessage = new Map();

    const handleLine = (line) => {
      if (!line) return;
      let ev;
      try {
        ev = JSON.parse(line);
      } catch {
        return;
      }
      if (ev.type === 'end') {
        ended = true;
        return;
      }
      if (ev.type === 'control' && ev.detail) {
        if (ev.detail.kind === 'conversation-id' && ev.detail.conversationId) {
          this.conversationId = ev.detail.conversationId;
        }
        return;
      }
      if (ev.type === 'diagnostic') {
        diagnostics.push(ev);
        return;
      }
      if (ev.type === 'state' && typeof ev.conversationState === 'string') {
        try {
          this.conversationState = JSON.parse(ev.conversationState);
        } catch {}
        return;
      }
      if (ev.type !== 'content') return;
      const id = ev.messageId || 'default';
      const t = textOf(ev);
      if (t === null) return;
      const prev = byMessage.get(id) || '';
      // revisions can be "replace" or "append"; the constant always carries the
      // full current value, so keep the longest.
      const next = t.length >= prev.length ? t : prev;
      byMessage.set(id, next);
      if (next.length > finalText.length) finalText = next;
      if (finalText.length > emitted.length) {
        onDelta(finalText.slice(emitted.length));
        emitted = finalText;
      }
    };

    while (!ended) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      let idx;
      while ((idx = buffer.indexOf('\n')) >= 0) {
        const line = buffer.slice(0, idx).trim();
        buffer = buffer.slice(idx + 1);
        handleLine(line);
      }
    }
    if (buffer.trim()) handleLine(buffer.trim());

    // The origin accepts the whole HTTP flow but can still refuse the turn
    // upstream. It reports that as a diagnostic event and closes the stream
    // without content; surface it instead of returning empty text.
    const refused = diagnostics.find((d) => d.kind === 'source_submission_unavailable');
    if (refused && !finalText) {
      let upstreamStatus = null;
      try {
        upstreamStatus = JSON.parse(refused.payload || '{}').status ?? null;
      } catch {}
      const err = new AnonClientError(
        'turn refused upstream: source_submission_unavailable (status ' + upstreamStatus + ')',
        { status: upstreamStatus },
      );
      err.diagnostics = diagnostics;
      err.upstreamStatus = upstreamStatus;
      this._lastError = err;
      throw err;
    }

    return {
      text: finalText,
      conversationId: this.conversationId,
      operationId,
      assistantMessageId,
      diagnostics,
    };
  }

  async close() {
    try {
      this._abort?.abort();
    } catch {}
    this._abort = null;
  }
}

export default AnonClient;
