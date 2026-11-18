
import { AnonRelay } from './lib/anon-relay.mjs';
const relay = new AnonRelay({ finalizeTransport: 'rawtls', templatePath: 'deploy/tls-template-chrome.bin', timeoutMs: 180000 });
const conn = await relay._connection();
console.log('lease:', typeof conn, Object.keys(conn || {}).join(','));
const navHeaders = {
  'user-agent': relay.ua,
  accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8',
  'accept-language': 'en-US,en;q=0.9',
  'sec-fetch-dest': 'document', 'sec-fetch-mode': 'navigate', 'sec-fetch-site': 'none', 'sec-fetch-user': '?1',
  'upgrade-insecure-requests': '1',
};
const t0 = Date.now();
const res = await conn.request('https://chatgpt.com/', { method: 'GET', headers: navHeaders, timeoutMs: 20000 });
console.log('status:', res.status, '| bytes:', res.body.length, '| ms:', Date.now() - t0);
const html = res.body.toString('utf8');
console.log('affinity:', /conversation-document-affinity/.test(html));
console.log('head:', JSON.stringify(html.slice(0, 200)));
process.exit(0);
