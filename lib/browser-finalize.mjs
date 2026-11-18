// Mint the chatRequirementsToken from a real browser page.
//
// The upstream binds that token to the connection that finalized it. When the Node
// connection is throttled, routing only this one ~350 ms POST through a warm Chrome page
// keeps the long NDJSON turn streaming from Node.
import { launchChrome, connectToPage } from './cdp.mjs';

export class BrowserFinalizer {
  constructor(opts = {}) {
    this.port = opts.port || 9222;
    this.userDataDir = opts.userDataDir || './.chrome-finalize';
    this.headless = opts.headless !== false;
    this.urlHint = opts.urlHint || 'chatgpt.com';
    this.cdp = null;
    this.ready = false;
  }

  async start() {
    await launchChrome({ userDataDir: this.userDataDir, port: this.port, headless: this.headless });
    const conn = await connectToPage(this.port, { urlHint: this.urlHint });
    this.cdp = conn.cdp;
    await this.cdp.send('Page.enable');
    await this.cdp.send('Runtime.enable');
    // make sure we are on the anonymous app origin
    const href = await this.cdp.evaluate('location.href');
    if (!/^https:\/\/chatgpt\.com\//.test(String(href))) {
      await this.cdp.send('Page.navigate', { url: 'https://chatgpt.com/' });
      await new Promise((r) => setTimeout(r, 8000));
    }
    this.ready = true;
    return this;
  }

  // Chrome closes idle DevTools sockets, so every call re-checks the connection and
  // reconnects transparently. Without this the second turn fails with "CDP not connected".
  async ensureConnected() {
    if (this.cdp && this.cdp.ws && this.cdp.ws.readyState === 1) return;
    const conn = await connectToPage(this.port, { urlHint: this.urlHint });
    this.cdp = conn.cdp;
    await this.cdp.send('Page.enable');
    await this.cdp.send('Runtime.enable');
  }

  // finalizeHook(body) -> { status, token }
  async finalize(body) {
    if (!this.ready) await this.start();
    try {
      await this.ensureConnected();
    } catch (e) {
      // one reconnect attempt, then fall through and let the caller see the failure
      try { await this.start(); } catch (e2) {}
    }
    const script = [
      '(async () => {',
      '  try {',
      '    const res = await fetch("/unauth-mweb/sentinel/chat-requirements/finalize", {',
      '      method: "POST",',
      '      headers: { "content-type": "application/json" },',
      '      body: ' + JSON.stringify(JSON.stringify(body)) + ',',
      '    });',
      '    const text = await res.text();',
      '    let token = null;',
      '    try { token = (JSON.parse(text) || {}).token || null; } catch (e) {}',
      '    return JSON.stringify({ status: res.status, token: token, body: token ? null : text.slice(0, 200) });',
      '  } catch (e) { return JSON.stringify({ status: 0, token: null, body: String(e) }); }',
      '})()',
    ].join('\n');
    let raw;
    try {
      raw = await this.cdp.evaluate(script, { awaitPromise: true });
    } catch (e) {
      if (!/CDP not connected|socket closed|socket error/i.test(String(e && e.message))) throw e;
      // the socket died between the check and the call: reconnect once and retry
      await this.ensureConnected();
      raw = await this.cdp.evaluate(script, { awaitPromise: true });
    }
    try { return JSON.parse(raw); } catch (e) { return { status: 0, token: null, body: String(raw).slice(0, 200) }; }
  }

  // convenience: returns a bound function for AnonRelay({ finalizeHook })
  hook() { return (body) => this.finalize(body); }

  async close() {
    if (this.cdp) { try { await this.cdp.close(); } catch (e) {} }
  }
}
