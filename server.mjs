// OpenAI-compatible HTTP facade over the anonymous ChatGPT web app.
import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ChatGPTWeb } from './lib/chatgpt.mjs';
import { AnonRelay, RelayError } from './lib/anon-relay.mjs';
import { BrowserFinalizer } from './lib/browser-finalize.mjs';

const ROOT = path.dirname(fileURLToPath(import.meta.url));
const CONFIG_PATH = path.join(ROOT, 'config.json');
const config = JSON.parse(fs.readFileSync(CONFIG_PATH, 'utf8'));

const MODEL_ALIASES = new Set([
  'chatgpt-web', 'gpt-4o', 'gpt-4o-mini', 'gpt-4', 'gpt-4-turbo', 'gpt-3.5-turbo',
  'o1', 'o3', 'o4-mini', 'gpt-5', 'gpt-5-mini', 'auto', 'default'
]);

// ---------- serialised job queue (one browser page == one worker) ----------
class Queue {
  constructor() {
    this.tail = Promise.resolve();
    this.pending = 0;
    this.active = 0;
  }
  size() { return this.pending; }
  run(fn) {
    this.pending += 1;
    const exec = () => {
      this.active += 1;
      return Promise.resolve()
        .then(fn)
        .finally(() => { this.active -= 1; this.pending -= 1; });
    };
    const p = this.tail.then(exec, exec);
    this.tail = p.then(() => undefined, () => undefined);
    return p;
  }
}

const queue = new Queue();
// Two interchangeable backends:
//   "node"    - pure Node over node:http2 with Chrome's HTTP/2 fingerprint. No browser.
//   "browser" - drives a real Chrome (the original path). Kept as a fallback.
const BACKEND = String(config.backend || 'node').toLowerCase();

function makeBackend() {
  if (BACKEND === 'browser') {
    const web = new ChatGPTWeb(config);
    return {
      kind: 'browser',
      start: () => web.start(),
      close: () => web.close(),
      newChat: () => web.newChat(),
      ask: (prompt, opts) => web.ask(prompt, opts),
      snapshot: () => web.snapshot(),
      get ready() { return web.ready; },
    };
  }
  // finalizeVia: "browser" mints the chat-requirements token from a real Chrome page.
  // The upstream binds that token to the connection that finalized it, so this is the
  // escape hatch when the Node connection is throttled. Everything else stays in Node.
  const finalizeVia = String(config.finalizeVia || 'node').toLowerCase();
  // ---- egress pool ---------------------------------------------------------
  // Each egress is one IP identity, so each gets ONE dedicated relay (its quota, its
  // breaker, its cookies). "" = direct egress; "socks5://host:port" = a tunnel (WARP,
  // wireproxy, or any SOCKS5). Round-robin skips egresses whose breaker is open so a
  // tripped IP stops receiving traffic instead of extending its own penalty.
  const envEgresses = String(process.env.EGRESS_LIST || '').split(',').map((s) => s.trim()).filter(Boolean);
  const directEnv = String(process.env.INCLUDE_DIRECT || '').toLowerCase();
  const wantDirect = directEnv === '0' ? false : (directEnv === '1' || envEgresses.length === 0);
  const EGRESS_POOL = [
    ...(envEgresses.length ? envEgresses : (config.egresses || [])),
    config.socks5 ? 'socks5://' + (config.socks5.proxyHost ? config.socks5.proxyHost + ':' : '') + (config.socks5.proxyPort || 40000) : null,
    wantDirect ? '' : null,
  ].filter((e) => e != null);
  const relays = []; // { relay, socks5, busyUntil }
  let rr = 0;

  function parseSocks5(entry) {
    if (!entry) return null;
    const m = String(entry).replace(/^socks5:\/\//, '');
    const at = m.indexOf('@');
    const hostPort = at >= 0 ? m.slice(at + 1) : m;
    const [host, port] = hostPort.split(':');
    return { proxyHost: host || '127.0.0.1', proxyPort: Number(port) || 1080 };
  }

  function makeRelay(socks5) {
    if (finalizeVia === 'rawtls') {
      return new AnonRelay({
        timeoutMs: config.requestTimeoutMs || 120000,
        timezone: config.timezone || 'Asia/Saigon',
        finalizeTransport: 'rawtls',
        templatePath: path.join(ROOT, 'deploy', 'tls-template-chrome.bin'),
        minTurnIntervalMs: config.turnSpacingMs || 0,
        socks5,
      });
    }
    // 'node' finalize with optional browser minting — kept for compatibility
    const relay = new AnonRelay({
      timeoutMs: config.requestTimeoutMs || 120000,
      timezone: config.timezone || 'Asia/Saigon',
      socks5,
    });
    return relay;
  }

  let finalizer = null;
  const browserMint = finalizeVia === 'browser';
  const baseRelay = makeRelay(parseSocks5(EGRESS_POOL[0]));

  const ensureRelay = async () => {
    if (browserMint && !baseRelay.finalizeHook) {
      finalizer = new BrowserFinalizer({
        port: config.finalizeChromePort || 9841,
        userDataDir: config.finalizeUserDataDir || './.chrome-finalize',
        headless: config.headless === true,
      });
      await finalizer.start();
      baseRelay.finalizeHook = finalizer.hook();
    }
    if (!baseRelay.affinity && !baseRelay.bootstrapped) await baseRelay.bootstrap().catch(() => {});
    return baseRelay;
  };

  // pick the least-recently-used relay whose breaker is closed
  function pickRelay() {
    if (!relays.length) throw new RelayError('egress pool is empty', { step: 'preflight' });
    for (let i = 0; i < relays.length; i++) {
      const slot = relays[(rr + i) % relays.length];
      if (!slot.relay.blockedUntil && !slot.relay._closed) { rr = (rr + i + 1) % relays.length; return slot; }
    }
    // everyone is tripped: fail with the nearest cooldown
    const next = Math.min(...relays.map((s) => s.relay.blockedUntil || Infinity));
    throw new RelayError('all egresses are rate limited; earliest retry in ' + Math.ceil((next - Date.now()) / 1000) + 's', {
      step: 'preflight', kind: 'quota', upstreamStatus: 429, retryAfterMs: Math.max(1000, next - Date.now()),
    });
  }

  async function ensureSlot(slot) {
    if (slot.relay.bootstrapped) return slot.relay;
    try {
      await slot.relay.bootstrap();
      slot.relay.bootstrapped = true;
    } catch (e) {
      // remember the failure briefly so pickRelay does not hand out a dead slot
      slot.relay._breakerUntil = Date.now() + 60000;
      throw e;
    }
    return slot.relay;
  }

  return {
    kind: 'node',
    get finalizeVia() { return finalizeVia; },
    get egressCount() { return EGRESS_POOL.length; },
    start: async () => {
      // warm one relay per egress, pool size = egress count (each = 1 connection, 32 KB)
      for (let i = 0; i < EGRESS_POOL.length; i++) {
        const socks5 = parseSocks5(EGRESS_POOL[i]);
        const relay = makeRelay(socks5);
        if (browserMint && i === 0 && finalizer) relay.finalizeHook = finalizer.hook();
        relays.push({ relay, socks5 });
        // a failed bootstrap must NOT kill the container - ask() bootstraps lazily
        await relay.bootstrap().catch((e) => { console.log('[egress ' + (i + 1) + '] bootstrap failed (lazy retry later):', String(e.message).split('\n')[0]); relay._breakerUntil = Date.now() + 60000; });
        relay.bootstrapped = !!relay.affinity;
      }
      return relays[0].relay;
    },
    close: async () => { for (const s of relays) s.relay.close(); if (finalizer) await finalizer.close(); },
    newChat: async () => { for (const s of relays) s.relay.newChat(); },
    ask: async (prompt, opts) => {
      let lastErr = null;
      for (let tries = 0; tries < Math.min(3, relays.length); tries++) {
        if (tries > 0) { METRICS.retries = (METRICS.retries || 0) + 1; }
        let slot;
        try { slot = pickRelay(); } catch (e) { throw e; }
        try {
          const relay = await ensureSlot(slot);
          return await relay.ask(prompt, { keepConversation: !!(opts && opts.keepConversation) });
        } catch (e) {
          lastErr = e;
          // bootstrap-level failures mean THIS egress is bad; another egress may work
          const slotName = slot && slot.socks5 ? ('socks5:' + slot.socks5.proxyPort) : (slot && slot.relay ? 'direct' : '?');
          console.log('[retry] egress ' + slotName + ' failed at ' + (e.step || '?') + ' (' + String(e.message).split('\n')[0].slice(0, 80) + ')');
          if (String(e.step || '') === 'bootstrap' || e.kind === 'stale_session' || e.kind === 'transient') continue;
          throw e;  // quota/blocked: do not burn another egress on the same turn
        }
      }
      throw lastErr;
    },
    snapshot: async () => ({
      url: 'https://chatgpt.com/ (node)',
      ready: relays.filter((s) => s.relay.bootstrapped).length + '/' + relays.length + ' egresses ready',
      turns: relays.reduce((a, s) => a + s.relay.stats.turns, 0),
      finalizeVia,
    }),
    diag() {
      const pct = (arr, p) => { if (!arr || !arr.length) return null; const s = [...arr].sort((a, b) => a - b); return s[Math.min(s.length - 1, Math.floor(s.length * p))]; };
      return {
        egresses: relays.map((s, i) => ({
          index: i + 1,
          target: s.socks5 ? ("socks5:" + s.socks5.proxyPort) : "direct",
          bootstrapped: !!s.relay.bootstrapped,
          breakerMs: Math.max(0, (s.relay.blockedUntil || 0) - Date.now()),
          lastHops: s.relay.lastHops || {},
          hops: Object.fromEntries(Object.entries(s.relay.stats.hops || {}).map(([k, v]) => [k, { n: v.length, p50: pct(v, 0.5), max: Math.max(...v) }])),
        })),
        queue: { pending: queue.pending || 0, active: queue.active || 0 },
        spacingMs: config.turnSpacingMs || 0,
        timeoutMs: config.requestTimeoutMs || 0,
      };
    },
    get ready() { return relays.every((s) => s.relay.bootstrapped); },

    // Late discovery: the provision process registers tunnels AFTER this server has
    // booted (so the container can never crash on registration). New tunnels appear in
    // egresses-live.json and are adopted here as fresh relay slots.
    startEgressWatcher() {
      const path2 = process.cwd() + '/egresses-live.json';
      const seen = new Set();
      setInterval(() => {
        try {
          const list = JSON.parse(fs.readFileSync(path2, "utf8"));
          for (const e of list) {
            if (seen.has(e)) continue;
            seen.add(e);
            const socks5 = parseSocks5(e);
            const relay = makeRelay(socks5);
            relays.push({ relay, socks5 });
            // A direct egress is only useful on a residential IP. Once a tunnel is live, the
            // direct slot is pure liability: it cannot bootstrap from a datacenter and its
            // Cloudflare tarpit stalls turns for the full timeout.
            const directIdx = relays.findIndex((s) => !s.socks5);
            if (directIdx >= 0) {
              const dead = relays.splice(directIdx, 1)[0];
              try { dead.relay.close(); } catch (e2) {}
              console.log("[egress] dropped the direct slot (tunnel present)");
            }
            console.log("[egress] adopted live egress " + e);
            relay.bootstrap().then(() => { relay.bootstrapped = true; console.log("[egress] adopted egress ready"); }).catch((err) => console.log("[egress] adopted bootstrap failed:", String(err && err.message).split("\\n")[0]));
          }
        } catch (err) {}
      }, 10000).unref();
    },
  };
}

const bot = makeBackend();
if (BACKEND === 'node') { try { bot.startEgressWatcher(); } catch (e) {} }

// ---------- metrics for the dashboard ----------
const METRICS = {
  startedAt: Date.now(),
  turns: 0, ok: 0, failed: 0,
  latencies: [],
  errorsByStep: {},
  errorsByKind: {},
  requests: [],
};
const MAX_REQUESTS = 200;
const MAX_LATENCIES = 500;

function recordRequest(entry) {
  METRICS.requests.unshift(entry);
  if (METRICS.requests.length > MAX_REQUESTS) METRICS.requests.length = MAX_REQUESTS;
}
function recordLatency(ms) {
  METRICS.latencies.push(ms);
  if (METRICS.latencies.length > MAX_LATENCIES) METRICS.latencies.shift();
}
function percentile(sorted, p) {
  if (!sorted.length) return 0;
  const i = Math.min(sorted.length - 1, Math.max(0, Math.round((p / 100) * (sorted.length - 1))));
  return sorted[i];
}
function statsSnapshot() {
  const sorted = [...METRICS.latencies].sort((a, b) => a - b);
  const total = METRICS.ok + METRICS.failed;
  return {
    uptimeMs: Date.now() - METRICS.startedAt,
    backend: BACKEND,
    turns: METRICS.turns,
    ok: METRICS.ok,
    failed: METRICS.failed,
    successRate: total ? Math.round((METRICS.ok / total) * 1000) / 10 : null,
    latency: {
      min: sorted.length ? sorted[0] : 0,
      p50: percentile(sorted, 50),
      p95: percentile(sorted, 95),
      max: sorted.length ? sorted[sorted.length - 1] : 0,
    },
    errorsByStep: METRICS.errorsByStep,
    errorsByKind: METRICS.errorsByKind,
    retries: METRICS.retries || 0,
    deduped: METRICS.deduped || 0,
    incomplete: METRICS.incomplete || 0,
    lastBackoffMs: METRICS.lastBackoffMs || 0,
    queue: { pending: queue.pending, active: queue.active },
    config: { port: config.port, backend: BACKEND, defaultModel: config.defaultModel, apiKeySet: !!config.apiKey },
  };
}
// Every turn goes through here so the dashboard sees real numbers.
// A double-click / double-Enter sends the same prompt twice within a second; without this
// the queue runs both and burns two quota units for one answer.
const INFLIGHT = new Map();
const INFLIGHT_WINDOW_MS = 15000;
async function recordedAsk(prompt, opts) {
  const dedupeKey = String(prompt) + "\u0000" + (opts && opts.keepConversation ? "k" : "n");
  const now = Date.now();
  for (const [k, v] of INFLIGHT) if (now - v.startedAt > INFLIGHT_WINDOW_MS) INFLIGHT.delete(k);
  const existing = INFLIGHT.get(dedupeKey);
  if (existing) {
    METRICS.deduped = (METRICS.deduped || 0) + 1;
    return existing.promise;
  }
  const entry = { startedAt: now, promise: null };
  const keep = !!(opts && (opts.keepConversation || opts.keep_conversation));
  // The queue lives INSIDE the coalesced promise: registering the key before queueing is
  // what lets a duplicate that arrives while we are still waiting coalesce.
  entry.promise = queue.run(async function () {
    if (!keep) await bot.newChat();
    return await askOnce(prompt, opts);
  }).finally(function () { if (INFLIGHT.get(dedupeKey) === entry) INFLIGHT.delete(dedupeKey); });
  INFLIGHT.set(dedupeKey, entry);
  return entry.promise;
}

async function askOnce(prompt, opts) {
  const t0 = Date.now();
  const preview = String(prompt || '').slice(0, 120);
  const keep = !!(opts && (opts.keepConversation || opts.keep_conversation));
  try {
    const result = await bot.ask(prompt, { ...opts, keepConversation: keep });
    const ms = Date.now() - t0;
    METRICS.turns++;
    METRICS.ok++;
    if (result && result.complete === false) METRICS.incomplete = (METRICS.incomplete || 0) + 1;
    recordLatency(ms);
    recordRequest({ at: Date.now(), prompt: preview, ms, status: 'ok', kind: null, error: null });
    return result;
  } catch (err) {
    const ms = Date.now() - t0;
    METRICS.turns++;
    noteFailure(err && err.step, err && err.kind);
    recordLatency(ms);
    recordRequest({ at: Date.now(), prompt: preview, ms, status: 'failed', kind: (err && err.kind) || 'unknown', error: String((err && err.message) || err).slice(0, 200) });
    throw err;
  }
}

function noteFailure(step, kind) {
  METRICS.failed++;
  const s = step || 'unknown';
  const k = kind || 'unknown';
  METRICS.errorsByStep[s] = (METRICS.errorsByStep[s] || 0) + 1;
  METRICS.errorsByKind[k] = (METRICS.errorsByKind[k] || 0) + 1;
}

// ---------- helpers ----------
function contentToText(content) {
  if (content == null) return '';
  if (typeof content === 'string') return content;
  if (Array.isArray(content)) {
    return content.map(function (part) {
      if (typeof part === 'string') return part;
      if (!part || typeof part !== 'object') return '';
      if (typeof part.text === 'string') return part.text;
      if (part.type === 'input_text' && typeof part.content === 'string') return part.content;
      return '';
    }).filter(Boolean).join('\n');
  }
  if (typeof content === 'object' && typeof content.text === 'string') return content.text;
  return '';
}

function buildPrompt(messages) {
  const list = (Array.isArray(messages) ? messages : []).map(function (m) {
    return { role: String((m && m.role) || 'user'), text: contentToText(m && m.content) };
  }).filter(function (m) { return m.text.trim().length > 0; });

  if (list.length === 0) return '';
  if (list.length === 1 && list[0].role === 'user') return list[0].text;

  const lines = [];
  for (const m of list) {
    if (m.role === 'system' || m.role === 'developer') lines.push('[System instruction]\n' + m.text);
    else if (m.role === 'assistant') lines.push('[Assistant]\n' + m.text);
    else if (m.role === 'tool') lines.push('[Tool result]\n' + m.text);
    else lines.push('[User]\n' + m.text);
  }
  lines.push('[Assistant]');
  return lines.join('\n\n');
}

function approxTokens(text) {
  if (!text) return 0;
  return Math.max(1, Math.round(String(text).length / 4));
}

function newId() {
  return 'chatcmpl-' + crypto.randomBytes(12).toString('hex');
}

function sendJson(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(body),
    'access-control-allow-origin': '*',
    'access-control-allow-headers': '*',
    'access-control-allow-methods': 'GET,POST,OPTIONS'
  });
  res.end(body);
}

function sendError(res, status, message, type) {
  sendJson(res, status, {
    error: { message: message, type: type || 'invalid_request_error', param: null, code: null }
  });
}

function readBody(req) {
  return new Promise(function (resolve, reject) {
    const chunks = [];
    let size = 0;
    req.on('data', function (c) {
      size += c.length;
      if (size > 32 * 1024 * 1024) { reject(new Error('body too large')); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', function () { resolve(Buffer.concat(chunks).toString('utf8')); });
    req.on('error', reject);
  });
}

function authorized(req) {
  if (!config.apiKey) return true;
  const h = req.headers['authorization'] || '';
  const token = h.replace(/^Bearer\s+/i, '').trim();
  return token === config.apiKey;
}

// ---------- chat completion ----------
async function handleChatCompletions(req, res, raw) {
  let payload;
  try { payload = JSON.parse(raw || '{}'); }
  catch (e) { return sendError(res, 400, 'invalid JSON body'); }

  const prompt = buildPrompt(payload.messages);
  if (!prompt) return sendError(res, 400, 'messages must contain at least one non-empty message');

  const model = MODEL_ALIASES.has(String(payload.model)) ? String(payload.model) : (config.defaultModel || 'chatgpt-web');
  const stream = payload.stream === true;
  const keepConversation = payload.keep_conversation === true || req.headers['x-chatgpt-keep-conversation'] === '1';
  const id = newId();
  const created = Math.floor(Date.now() / 1000);
  const timeoutMs = payload.timeout_ms || config.requestTimeoutMs || 180000;

  const job = recordedAsk(prompt, { timeoutMs: timeoutMs, keepConversation: keepConversation });

  if (!stream) {
    const result = await job;
    const promptTokens = approxTokens(prompt);
    const completionTokens = approxTokens(result.text);
    return sendJson(res, 200, {
      id: id,
      object: 'chat.completion',
      created: created,
      model: model,
      choices: [{
        index: 0,
        message: { role: 'assistant', content: result.text },
        finish_reason: result.complete === false ? 'length' : 'stop'
      }],
      usage: {
        prompt_tokens: promptTokens,
        completion_tokens: completionTokens,
        total_tokens: promptTokens + completionTokens
      },
      system_fingerprint: 'chatgpt-web-anon'
    });
  }

  // streaming
  res.writeHead(200, {
    'content-type': 'text/event-stream; charset=utf-8',
    'cache-control': 'no-cache, no-transform',
    connection: 'keep-alive',
    'x-accel-buffering': 'no',
    'access-control-allow-origin': '*'
  });

  const writeChunk = function (delta, finish) {
    const chunk = {
      id: id,
      object: 'chat.completion.chunk',
      created: created,
      model: model,
      choices: [{ index: 0, delta: delta, finish_reason: finish || null }]
    };
    res.write('data: ' + JSON.stringify(chunk) + '\n\n');
  };

  writeChunk({ role: 'assistant', content: '' });
  let sent = 0;
  let closed = false;
  req.on('close', function () { closed = true; });

  try {
    const result = await recordedAsk(prompt, {
        timeoutMs: timeoutMs,
        keepConversation: keepConversation,
        onDelta: function (delta) {
          if (closed) return;
          sent += delta.length;
          writeChunk({ content: delta });
        }
      });
    if (!closed) {
      // Some upstream paths deliver the answer only in the final event; onDelta then never
      // fires. Emit the whole text once so stream clients always receive the content.
      if (sent === 0 && result && result.text) writeChunk({ content: result.text });
      writeChunk({}, result && result.complete === false ? 'length' : 'stop');
      res.write('data: [DONE]\n\n');
      res.end();
    }
    return result;
  } catch (err) {
    if (!closed) {
      const message = String((err && err.message) || err);
      res.write('data: ' + JSON.stringify({ error: { message: message, type: 'upstream_error' } }) + '\n\n');
      res.write('data: [DONE]\n\n');
      res.end();
    }
    return null;
  }
}

// ---------- tester page ----------
const TESTER = [
  '<!doctype html><html><head><meta charset="utf-8"><title>chatgpt-web-api</title>',
  '<style>body{font:14px/1.5 system-ui;margin:0;background:#0f1115;color:#e6e6e6}',
  '#log{max-width:900px;margin:0 auto;padding:24px 16px 140px}',
  '.m{padding:10px 14px;border-radius:12px;margin:10px 0;white-space:pre-wrap;word-wrap:break-word}',
  '.u{background:#1d2432;border:1px solid #2b3446}.a{background:#151a22;border:1px solid #232a36}',
  'form{position:fixed;bottom:0;left:0;right:0;background:#0f1115;border-top:1px solid #232a36;padding:12px}',
  '.w{max-width:900px;margin:0 auto;display:flex;gap:8px}',
  'textarea{flex:1;background:#151a22;color:#e6e6e6;border:1px solid #2b3446;border-radius:10px;padding:10px;resize:none;height:48px}',
  'button{background:#2f6feb;color:#fff;border:0;border-radius:10px;padding:0 18px;cursor:pointer}',
  '</style></head><body><div id="log"></div>',
  '<form id="f"><div class="w"><textarea id="q" placeholder="Ask ChatGPT (no login)..."></textarea><button>Send</button></div></form>',
  '<script>',
  'var log=document.getElementById("log"),q=document.getElementById("q"),f=document.getElementById("f"),busy=false;',
  'function add(cls,txt){var d=document.createElement("div");d.className="m "+cls;d.textContent=txt;log.appendChild(d);window.scrollTo(0,document.body.scrollHeight);return d;}',
  'f.onsubmit=async function(e){e.preventDefault();if(busy)return;var text=q.value.trim();if(!text)return;busy=true;q.value="";add("u",text);',
  'var out=add("a","...");var acc="";',
  'try{var r=await fetch("/v1/chat/completions",{method:"POST",headers:{"content-type":"application/json"},',
  'body:JSON.stringify({model:"chatgpt-web",stream:true,messages:[{role:"user",content:text}]})});',
  'var rd=r.body.getReader(),dec=new TextDecoder(),buf="";',
  'for(;;){var x=await rd.read();if(x.done)break;buf+=dec.decode(x.value,{stream:true});',
  'var i;while((i=buf.indexOf("\\n\\n"))>=0){var line=buf.slice(0,i);buf=buf.slice(i+2);',
  'if(line.indexOf("data: ")===0){var p=line.slice(6);if(p==="[DONE]")continue;try{var j=JSON.parse(p);',
  'if(j.error){acc+="\\n[error] "+j.error.message;}else if(j.choices&&j.choices[0].delta&&j.choices[0].delta.content){acc+=j.choices[0].delta.content;}',
  'out.textContent=acc||"...";}catch(err){}}}}}catch(err){out.textContent="request failed: "+err.message;}',
  'out.textContent=acc||"(empty)";busy=false;};',
  '</script></body></html>'
].join('\n');

// ---------- router ----------
const server = http.createServer(async function (req, res) {
  const url = new URL(req.url, 'http://' + (req.headers.host || 'localhost'));

  if (req.method === 'OPTIONS') {
    res.writeHead(204, {
      'access-control-allow-origin': '*',
      'access-control-allow-headers': '*',
      'access-control-allow-methods': 'GET,POST,OPTIONS'
    });
    return res.end();
  }

  try {
    if (req.method === 'GET' && (url.pathname === '/' || url.pathname === '/index.html')) {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      return res.end(TESTER);
    }

    if (req.method === 'GET' && url.pathname === '/health') {
      let snap = null;
      try { snap = await bot.snapshot(); } catch (e) { snap = { error: String(e.message || e) }; }
      return sendJson(res, 200, {
        status: 'ok',
        backend: BACKEND,
        browser: BACKEND === 'browser' ? (bot.ready ? 'attached' : 'down') : 'not used',
        queue: { pending: queue.pending, active: queue.active },
        page: snap ? { url: snap.url, ready: snap.ready, turns: snap.turns } : null,
        config: { port: config.port, headless: !!config.headless, defaultModel: config.defaultModel }
      });
    }

    if (req.method === 'GET' && url.pathname === '/v1/models') {
      const created = Math.floor(Date.now() / 1000);
      return sendJson(res, 200, {
        object: 'list',
        data: [
          { id: 'chatgpt-web', object: 'model', created: created, owned_by: 'chatgpt.com' },
          { id: 'gpt-4o', object: 'model', created: created, owned_by: 'chatgpt.com' },
          { id: 'gpt-4o-mini', object: 'model', created: created, owned_by: 'chatgpt.com' }
        ]
      });
    }

    if (req.method === 'POST' && (url.pathname === '/v1/chat/completions' || url.pathname === '/chat/completions')) {
      if (!authorized(req)) return sendError(res, 401, 'invalid api key', 'authentication_error');
      const raw = await readBody(req);
      const out = await handleChatCompletions(req, res, raw);
      return out;
    }

    if (req.method === 'POST' && url.pathname === '/v1/completions') {
      if (!authorized(req)) return sendError(res, 401, 'invalid api key', 'authentication_error');
      const raw = await readBody(req);
      let payload = {};
      try { payload = JSON.parse(raw || '{}'); } catch (e) { return sendError(res, 400, 'invalid JSON body'); }
      const prompt = contentToText(payload.prompt);
      if (!prompt) return sendError(res, 400, 'prompt is required');
      const id = newId();
      const created = Math.floor(Date.now() / 1000);
      const result = await recordedAsk(prompt, { timeoutMs: payload.timeout_ms || config.requestTimeoutMs });
      return sendJson(res, 200, {
        id: id,
        object: 'text_completion',
        created: created,
        model: String(payload.model || 'chatgpt-web'),
        choices: [{ text: result.text, index: 0, logprobs: null, finish_reason: 'stop' }],
        usage: {
          prompt_tokens: approxTokens(prompt),
          completion_tokens: approxTokens(result.text),
          total_tokens: approxTokens(prompt) + approxTokens(result.text)
        }
      });
    }

    if (req.method === 'POST' && url.pathname === '/admin/reset') {
      await queue.run(function () { return bot.newChat(); });
      return sendJson(res, 200, { ok: true });
    }

    if (req.method === 'GET' && (url.pathname === '/dashboard' || url.pathname === '/dashboard/')) {
      const file = path.join(ROOT, 'public', 'dashboard.html');
      return fs.readFile(file, function (err, buf) {
        if (err) {
          res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8' });
          return res.end('public/dashboard.html not found');
        }
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'content-length': buf.length, 'cache-control': 'no-store' });
        res.end(buf);
      });
    }

    if (req.method === 'GET' && url.pathname === '/api/diag') {
      const out = (typeof bot.diag === "function") ? bot.diag() : null;
      return sendJson(res, 200, out || { error: "diag unavailable" });
    }

    if (req.method === 'GET' && url.pathname === '/api/stats') {
      return sendJson(res, 200, statsSnapshot());
    }

    if (req.method === 'GET' && url.pathname === '/api/requests') {
      return sendJson(res, 200, METRICS.requests);
    }

    if (req.method === 'POST' && url.pathname === '/api/test') {
      if (!authorized(req)) return sendError(res, 401, 'invalid api key', 'authentication_error');
      let payload = {};
      try { payload = JSON.parse((await readBody(req)) || '{}'); } catch (e) { return sendError(res, 400, 'invalid JSON body'); }
      const prompt = contentToText(payload.prompt) || 'Say only: dashboard-ok';
      const t0 = Date.now();
      try {
        const result = await recordedAsk(prompt, { timeoutMs: config.requestTimeoutMs });
        return sendJson(res, 200, { ok: true, text: result.text, ms: Date.now() - t0 });
      } catch (err) {
        return sendJson(res, 200, { ok: false, error: String((err && err.message) || err), ms: Date.now() - t0 });
      }
    }

    if (req.method === 'POST' && url.pathname === '/api/reset') {
      if (!authorized(req)) return sendError(res, 401, 'invalid api key', 'authentication_error');
      await queue.run(function () { return bot.newChat(); });
      return sendJson(res, 200, { ok: true });
    }

    return sendError(res, 404, 'not found: ' + req.method + ' ' + url.pathname, 'not_found');
  } catch (err) {
    const message = String((err && err.message) || err);
    if (!res.headersSent) {
      // An upstream quota is a 429 with Retry-After, not a 500: clients and SDKs retry on it.
      const kind = err && err.kind;
      if (kind === 'quota' || (err && err.upstreamStatus === 429)) {
        const waitMs = (err && err.retryAfterMs) || 20000;
        try { res.setHeader('retry-after', String(Math.ceil(waitMs / 1000))); } catch (e) {}
        return sendError(res, 429, message, 'rate_limit_error');
      }
      return sendError(res, 500, message, 'server_error');
    }
    try { res.end(); } catch (e) {}
  }
});

async function main() {
  // Listen FIRST so the container is healthy immediately; egress bootstrapping is lazy.
  console.log('[chatgpt-web-api] starting...');
  server.listen(config.port, process.env.HOST || config.host || '0.0.0.0', function () {
    const host = config.host || '127.0.0.1';
    console.log('[chatgpt-web-api] listening on http://' + host + ':' + config.port);
    console.log('[chatgpt-web-api] POST /v1/chat/completions  (OpenAI compatible)');
    bot.start().then(() => console.log('[chatgpt-web-api] egress pool ready')).catch((e) => console.log('[chatgpt-web-api] pool start failed (lazy):', String(e.message).split('\n')[0]));
    console.log('[chatgpt-web-api] GET  /                      (tester UI)');
  });
}

process.on('SIGINT', async function () {
  console.log('\n[chatgpt-web-api] shutting down');
  try { await bot.close(); } catch (e) {}
  process.exit(0);
});

main().catch(function (err) {
  console.error('[chatgpt-web-api] fatal:', err && err.message ? err.message : err);
  process.exit(1);
});