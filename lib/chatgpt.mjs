// Drives the logged-out (anonymous) ChatGPT web app through CDP.
//
// Two independent read paths:
//   1. The in-page hook (lib/page-hook.js) tees the conversation NDJSON stream and
//      exposes real token deltas -> used for streaming.
//   2. The rendered turn list -> fallback when the NDJSON path yields nothing.
//
// The relay never replays the private protocol: it types into the real composer and
// clicks the real send button, so Cloudflare / sentinel / Turnstile stay satisfied
// by the browser itself.
import { launchChrome, connectToPage } from './cdp.mjs';
import { setTimeout as sleep } from 'node:timers/promises';
import path from 'node:path';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const HOOK_SOURCE = fs.readFileSync(path.join(HERE, 'page-hook.js'), 'utf8');
const HOME = 'https://chatgpt.com/';
const COMPOSER = '#mobile-composer-prompt, #prompt-textarea, textarea[aria-label], textarea';

// ---------- page-side helpers ----------

function psState() {
  const composer = document.querySelector('#mobile-composer-prompt, #prompt-textarea, textarea[aria-label], textarea');
  const inChrome = function (el) {
    return !!(el && el.closest && el.closest('nav, [role="navigation"], aside, header, [data-testid="sidebar"]'));
  };
  const ols = Array.prototype.slice
    .call(document.querySelectorAll('ol'))
    .filter(function (o) { return !inChrome(o) && (!o.parentElement || !o.parentElement.closest('ol')); });
  let list = null;
  let best = -1;
  for (let i = 0; i < ols.length; i++) {
    const n = ols[i].querySelectorAll(':scope > li').length;
    if (n > best) { best = n; list = ols[i]; }
  }
  const turns = list ? Array.prototype.slice.call(list.querySelectorAll(':scope > li')) : [];
  const last = turns.length ? turns[turns.length - 1] : null;
  const stop = Array.prototype.slice.call(document.querySelectorAll('button')).find(function (b) {
    const l = (b.getAttribute('aria-label') || '') + ' ' + (b.getAttribute('data-testid') || '');
    return /stop/i.test(l);
  });
  const cap = window.__nd || null;
  return {
    url: location.href,
    ready: !!composer,
    turns: turns.length,
    lastText: last ? last.innerText || '' : '',
    streaming: !!stop,
    cap: cap ? {
      started: cap.started, done: cap.done, events: cap.events,
      text: cap.text, status: cap.status, ended: cap.ended,
      convId: cap.convId, error: cap.error
    } : null,
    bodyText: (document.body.innerText || '').slice(0, 4000)
  };
}

function psResetCapture() {
  if (typeof window.__ndReset === 'function') { window.__ndReset(); return true; }
  return false;
}

function psFocusComposer() {
  const el = document.querySelector('#mobile-composer-prompt, #prompt-textarea, textarea[aria-label], textarea');
  if (!el) return false;
  el.focus();
  try { if (el.tagName === 'TEXTAREA') el.setSelectionRange(el.value.length, el.value.length); } catch (e) {}
  return true;
}

function psComposerValue() {
  const el = document.querySelector('#mobile-composer-prompt, #prompt-textarea, textarea[aria-label], textarea');
  if (!el) return null;
  return el.tagName === 'TEXTAREA' ? el.value : el.innerText || '';
}

function psSetComposer(text) {
  const el = document.querySelector('#mobile-composer-prompt, #prompt-textarea, textarea[aria-label], textarea');
  if (!el) return false;
  el.focus();
  if (el.tagName === 'TEXTAREA') {
    const setter = Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value').set;
    setter.call(el, text);
    el.dispatchEvent(new Event('input', { bubbles: true }));
  } else {
    el.textContent = text;
    el.dispatchEvent(new InputEvent('input', { bubbles: true, data: text, inputType: 'insertText' }));
  }
  return true;
}

function psClickSend() {
  const btns = Array.prototype.slice.call(document.querySelectorAll('button'));
  const b =
    btns.find(function (x) { return /send message/i.test(x.getAttribute('aria-label') || ''); }) ||
    btns.find(function (x) { return x.getAttribute('data-testid') === 'send-button'; }) ||
    btns.find(function (x) { return /^send$/i.test((x.getAttribute('aria-label') || '').trim()); });
  if (!b) return 'no-button';
  if (b.disabled) return 'disabled';
  b.click();
  return 'clicked';
}

// A request that timed out mid-stream leaves the app in "generating" state, which
// replaces the send button with "Stop generating" and wedges every later request.
function psAbortGeneration() {
  const btns = Array.prototype.slice.call(document.querySelectorAll('button'));
  const stop = btns.find(function (b) {
    const l = (b.getAttribute('aria-label') || '') + ' ' + (b.getAttribute('data-testid') || '');
    return /stop/i.test(l);
  });
  if (stop) { stop.click(); return true; }
  return false;
}

function psDismissCookies() {
  const btns = Array.prototype.slice.call(document.querySelectorAll('button'));
  const b =
    btns.find(function (x) { return /reject non-essential/i.test(x.innerText || ''); }) ||
    btns.find(function (x) { return /accept all/i.test(x.innerText || ''); });
  if (b) { b.click(); return true; }
  return false;
}

// ---------- driver ----------

export class ChatGPTWeb {
  constructor(config) {
    this.cfg = config || {};
    this.cdp = null;
    this.port = this.cfg.chromePort || 9222;
    this.ready = false;
    this.lastUrl = null;
    this.lastConvId = null;
  }

  async evaluate(fn, ...args) {
    if (!this.cdp) throw new Error('browser-not-started');
    const src = '(' + fn.toString() + ')(' + args.map(function (a) { return JSON.stringify(a); }).join(',') + ')';
    return await this.cdp.evaluate(src, { timeoutMs: 30000 });
  }

  async waitFor(check, timeoutMs, intervalMs) {
    const deadline = Date.now() + timeoutMs;
    let lastErr = null;
    while (Date.now() < deadline) {
      try {
        const v = await check();
        if (v) return v;
      } catch (e) { lastErr = e; }
      await sleep(intervalMs || 400);
    }
    throw new Error('timeout waiting for page state' + (lastErr ? ': ' + lastErr.message : ''));
  }

  async installHook() {
    if (!this.cdp) return;
    await this.cdp.send('Page.addScriptToEvaluateOnNewDocument', { source: HOOK_SOURCE }).catch(function () {});
    await this.cdp.evaluate(HOOK_SOURCE, { timeoutMs: 15000 }).catch(function () {});
  }

  async start() {
    const info = await launchChrome({
      chromePath: this.cfg.chromePath || undefined,
      userDataDir: path.resolve(this.cfg.userDataDir || './.chrome-profile'),
      port: this.port,
      headless: !!this.cfg.headless,
      windowSize: this.cfg.windowSize || '1280,900'
    });
    this.port = info.port;
    const connected = await connectToPage(this.port, { urlHint: 'chatgpt.com' });
    this.cdp = connected.cdp;
    await this.cdp.send('Page.enable');
    await this.cdp.send('Runtime.enable');
    await this.installHook();
    await this.ensureReady();
    this.ready = true;
    return this;
  }

  async ensureReady() {
    const st = await this.evaluate(psState).catch(function () { return null; });
    const onSite = st && String(st.url || '').includes('chatgpt.com');
    if (!st || !st.ready || !onSite) {
      await this.cdp.send('Page.navigate', { url: HOME });
      await this.waitFor(async () => {
        const s = await this.evaluate(psState).catch(function () { return null; });
        return s && s.ready ? s : null;
      }, 60000, 500);
      await this.installHook();
    }
    await this.evaluate(psDismissCookies).catch(function () {});
    await sleep(150);
  }

  async newChat() {
    await this.ensureReady();
    if (await this.evaluate(psAbortGeneration).catch(function () { return false; })) {
      await sleep(600);
    }
    const st = await this.evaluate(psState);
    const atRoot = String(st.url || '').replace(/\/+$/, '') === 'https://chatgpt.com';
    if (st.turns === 0 && atRoot) {
      await this.evaluate(psResetCapture).catch(function () {});
      return;
    }
    await this.cdp.send('Page.navigate', { url: HOME });
    await this.waitFor(async () => {
      const s = await this.evaluate(psState).catch(function () { return null; });
      return s && s.ready && s.turns === 0 ? s : null;
    }, 60000, 400);
    await this.evaluate(psDismissCookies).catch(function () {});
    await this.evaluate(psResetCapture).catch(function () {});
  }

  async snapshot() {
    return await this.evaluate(psState);
  }

  async ask(prompt, opts) {
    const options = opts || {};
    const onDelta = typeof options.onDelta === 'function' ? options.onDelta : function () {};
    const timeoutMs = options.timeoutMs || this.cfg.requestTimeoutMs || 180000;

    await this.ensureReady();
    // Clear any generation left over from a previous aborted request.
    if (await this.evaluate(psAbortGeneration).catch(function () { return false; })) {
      await sleep(600);
    }
    await this.evaluate(psResetCapture).catch(function () {});
    const before = await this.evaluate(psState);
    const baseTurns = before.turns;

    // type through real input events so React/ProseMirror state stays consistent
    await this.evaluate(psSetComposer, '');
    await sleep(60);
    await this.evaluate(psFocusComposer);
    await this.cdp.send('Input.insertText', { text: prompt }, 20000);
    let typed = await this.evaluate(psComposerValue);
    if (!typed || !String(typed).trim()) {
      await this.evaluate(psSetComposer, prompt);
      typed = await this.evaluate(psComposerValue);
    }
    if (!typed || !String(typed).trim()) throw new Error('could not fill the composer');

    // The send button only renders once the composer holds text; give React a
    // moment instead of failing the request on the first poll.
    let clicked = 'no-button';
    const clickDeadline = Date.now() + 8000;
    while (Date.now() < clickDeadline) {
      clicked = await this.evaluate(psClickSend);
      if (clicked === 'clicked') break;
      await sleep(150);
      if (clicked === 'disabled') {
        // text may not have landed in the editor yet; retype once
        await this.evaluate(psSetComposer, prompt);
        await sleep(150);
      }
    }
    if (clicked !== 'clicked') throw new Error('send button unavailable: ' + clicked);

    const deadline = Date.now() + timeoutMs;
    let emitted = 0;
    let lastChangeAt = Date.now();
    let source = 'none';
    let lastState = null;

    while (Date.now() < deadline) {
      const s = await this.evaluate(psState).catch(function () { return null; });
      if (!s) { await sleep(150); continue; }
      lastState = s;

      const cap = s.cap || {};
      const streamText = typeof cap.text === 'string' ? cap.text : '';
      const domText = s.turns >= baseTurns + 1 ? s.lastText || '' : '';
      const text = streamText.length >= domText.length ? streamText : domText;
      if (text.length > emitted) {
        if (streamText.length >= domText.length) source = 'ndjson'; else source = 'dom';
        onDelta(text.slice(emitted));
        emitted = text.length;
        lastChangeAt = Date.now();
      }

      if (cap.error) throw new Error('chatgpt-web stream error: ' + cap.error);

      const finished =
        cap.ended === true ||
        cap.status === 'complete' ||
        (s.streaming === false && emitted > 0 && Date.now() - lastChangeAt > 1200);

      if (finished && emitted > 0) {
        return { text: text, url: s.url, conversationId: cap.convId || null, source: source };
      }

      if (emitted === 0 && s.turns < baseTurns + 1) {
        const m = (s.bodyText || '').match(/usage limit|reached your limit|Something went wrong|Try again later|log in to continue/i);
        if (m) throw new Error('chatgpt-web: ' + m[0]);
      }
      await sleep(120);
    }

    if (lastState) {
      const cap = lastState.cap || {};
      const fallback = (cap.text || lastState.lastText || '').trim();
      if (fallback) {
        if (fallback.length > emitted) onDelta(fallback.slice(emitted));
        return { text: fallback, url: lastState.url, conversationId: cap.convId || null, source: source, partial: true };
      }
    }
    throw new Error('timeout: no assistant answer within ' + timeoutMs + 'ms');
  }

  async close() {
    try { if (this.cdp) this.cdp.close(); } catch (e) {}
    this.cdp = null;
    this.ready = false;
  }
}
