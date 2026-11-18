
import fs from 'node:fs';
import { AnonRelay } from './lib/anon-relay.mjs';
const relay = new AnonRelay({ finalizeTransport: 'rawtls', templatePath: 'deploy/tls-template-chrome.bin', timeoutMs: 180000 });
await relay.bootstrap();
const out = [];
const orig = console.log;
console.log = (...a) => { const s = a.join(' '); if (s.startsWith('[ev] RAW ')) out.push(s.slice(9)); else orig(...a); };
const r = await relay.ask(process.argv[2] || 'NODE24-PROOF', { retries: 0 });
console.log = orig;
fs.writeFileSync('.dil-samples.jsonl', out.join('\n'));
console.log('samples:', out.length, '| final len:', r.text.length);
relay.close();
process.exit(0);
