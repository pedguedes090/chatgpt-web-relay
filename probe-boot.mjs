
import { AnonRelay } from './lib/anon-relay.mjs';
const r = new AnonRelay({ finalizeTransport: 'rawtls', templatePath: 'deploy/tls-template-chrome.bin', timeoutMs: 180000 });
const t0 = Date.now();
try {
  await r.bootstrap();
  console.log('bootstrap OK in', Date.now() - t0, 'ms');
} catch (e) {
  console.log('bootstrap FAIL in', Date.now() - t0, 'ms:', String(e.message).slice(0, 120));
}
r.close();
process.exit(0);
