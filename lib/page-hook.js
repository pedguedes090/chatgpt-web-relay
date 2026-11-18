// Injected into the chatgpt.com page before any app script runs.
// It tees the conversation NDJSON stream so the relay can read real token deltas
// while the page keeps rendering normally.
(() => {
  if (window.__ndReset) return;

  window.__ndReset = function () {
    window.__nd = {
      started: 0, done: 0, lines: 0, events: 0,
      text: '', status: 'idle', activeId: null,
      convId: null, error: null, ended: false,
      source: null, dbg: []
    };
  };
  window.__ndReset();

  const origFetch = window.fetch;

  function urlOf(input) {
    try {
      if (typeof input === 'string') return input;
      if (input && typeof input.href === 'string') return input.href;
      if (input && typeof input.url === 'string') return input.url;
    } catch (e) {}
    return '';
  }

  function nonEmpty(v) {
    return typeof v === 'string' && v.length > 0 ? v : null;
  }

  // The lightweight renderer has shipped several shapes for the same payload.
  function extractText(ev) {
    const a = nonEmpty(ev.markdown);
    if (a) return { text: a, from: 'markdown' };

    const b = nonEmpty(ev.fallbackMarkdown);
    if (b) return { text: b, from: 'fallbackMarkdown' };

    const dil = ev.dil;
    if (dil && dil.constants) {
      const c = dil.constants;
      const c0 = Array.isArray(c) ? nonEmpty(c[0]) : nonEmpty(c['0']);
      if (c0) return { text: c0, from: 'dil.constants[0]' };
    }

    if (ev.content && Array.isArray(ev.content.parts)) {
      const joined = ev.content.parts.filter(function (p) { return typeof p === 'string'; }).join('');
      if (joined.length) return { text: joined, from: 'content.parts' };
    }

    if (typeof ev.text === 'string' && ev.text.length) return { text: ev.text, from: 'text' };
    return null;
  }

  function apply(line) {
    const S = window.__nd;
    if (!S) return;
    let ev;
    try { ev = JSON.parse(line); } catch (e) { return; }
    S.events++;

    if (ev.type === 'end') { S.ended = true; S.status = 'complete'; return; }

    if (ev.type === 'control' && ev.detail) {
      const k = ev.detail.kind;
      if (k === 'conversation-id' && ev.detail.conversationId) S.convId = ev.detail.conversationId;
      if (k === 'error' || k === 'turn-error' || k === 'stream-error') {
        S.error = JSON.stringify(ev.detail).slice(0, 600);
      }
      return;
    }

    if (ev.type === 'content') {
      if (ev.messageId && ev.messageId !== S.activeId) { S.activeId = ev.messageId; S.text = ''; }
      const found = extractText(ev);
      if (found && found.text.length >= S.text.length) {
        S.text = found.text;
        S.source = found.from;
      }
      if (S.dbg.length < 60) {
        S.dbg.push((ev.status || '?') + ':' + (found ? found.from + '=' + found.text.length : 'none'));
      }
      if (ev.status === 'complete') S.status = 'complete';
      else if (S.status === 'idle') S.status = 'streaming';
      return;
    }

    if (ev.type === 'error' || ev.type === 'turn_error') {
      S.error = JSON.stringify(ev).slice(0, 600);
    }
  }

  window.fetch = function (input, init) {
    const url = urlOf(input);
    const pending = origFetch.apply(this, arguments);
    if (!url || url.indexOf('conversation/updates') < 0) return pending;

    window.__nd.started++;
    return pending.then(function (res) {
      try {
        const pair = res.body.tee();
        const reader = pair[1].getReader();
        const dec = new TextDecoder();
        let buf = '';
        (function pump() {
          reader.read().then(function (r) {
            if (r.done) { window.__nd.done++; return; }
            buf += dec.decode(r.value, { stream: true });
            let i;
            while ((i = buf.indexOf('\n')) >= 0) {
              const line = buf.slice(0, i).trim();
              buf = buf.slice(i + 1);
              if (line) { window.__nd.lines++; apply(line); }
            }
            pump();
          }).catch(function (e) { window.__nd.error = String(e); window.__nd.done++; });
        })();
        const out = new Response(pair[0], { status: res.status, statusText: res.statusText, headers: res.headers });
        try { Object.defineProperty(out, 'url', { value: res.url }); } catch (e) {}
        return out;
      } catch (e) {
        window.__nd.error = 'tee:' + String(e);
        return res;
      }
    });
  };
})();
