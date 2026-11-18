
import { AnonRelay } from './lib/anon-relay.mjs';
import { renderDil } from './lib/dil-render.mjs';
const relay = new AnonRelay({ finalizeTransport: 'rawtls', templatePath: 'deploy/tls-template-chrome.bin', timeoutMs: 180000 });
await relay.bootstrap();
const origLog = console.log;
const revs = [];
console.log = (...a) => {
  const s = a.join(' ');
  if (s.startsWith('[ev] RAW ')) {
    try {
      const ev = JSON.parse(s.slice(9));
      const out = ev.dil && ev.dil.code ? renderDil(ev.dil.code, ev.dil.constants) : (ev.markdown || '');
      revs.push({ rev: ev.revision, mode: ev.mode, status: ev.status, len: out.length, tail: out.slice(-40) });
    } catch (e) {}
  } else origLog(...a);
};
const r = await relay.ask(process.argv[2], { retries: 0 });
console.log = origLog;
for (const v of revs) origLog('rev ' + v.rev + ' ' + v.mode + '/' + (v.status || '-') + ' len=' + v.len + ' tail=' + JSON.stringify(v.tail));
origLog('FINAL len=' + r.text.length + ' tail=' + JSON.stringify(r.text.slice(-40)));
relay.close();
process.exit(0);
