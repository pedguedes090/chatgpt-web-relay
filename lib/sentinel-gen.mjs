// Generates the sentinel "p" and "proofofwork" blobs the way the page does.
//
//   p     = "gAAAAAC" + base64(utf8(JSON.stringify(config)))
//   proof = "gAAAAAB" + base64(utf8(JSON.stringify(config with config[3] = nonce)))
//
// The nonce is a proof of work: fnv1a32(seed + encoded).slice(0, difficulty.length) <= difficulty.
// Nothing here is secret — no XOR key, no signature.
import crypto from 'node:crypto';

export function fnv1a32Hex(s) {
  let t = 2166136261;
  for (let i = 0; i < s.length; i++) {
    t ^= s.charCodeAt(i);
    t = Math.imul(t, 16777619) >>> 0;
  }
  t ^= t >>> 16;
  t = Math.imul(t, 2246822507) >>> 0;
  t ^= t >>> 13;
  t = Math.imul(t, 3266489909) >>> 0;
  t ^= t >>> 16;
  return (t >>> 0).toString(16).padStart(8, '0');
}

// t(config) from the page: JSON -> UTF-8 -> base64
export function encode(config) {
  return Buffer.from(JSON.stringify(config), 'utf8').toString('base64');
}

export const P_PREFIX = 'gAAAAAC';
export const PROOF_PREFIX = 'gAAAAAB';
// check() returns encoded + "~S"; every real proof ends with it. Not hashed, so it
// cannot invalidate the PoW — but leaving it off makes our blob structurally unlike the page's.
export const PROOF_SUFFIX = '~S';

// Build the 25-element telemetry array the page sends.
export function buildConfig(opts = {}) {
  const ua = opts.userAgent || 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36';
  const now = Date.now();
  return [
    3200,                                             // 0  screen.width + screen.height
    new Date().toString(),                            // 1  date
    4395630592,                                       // 2  performance.memory.jsHeapSizeLimit
    opts.nonce != null ? opts.nonce : 1,              // 3  PoW nonce (p uses 1)
    ua,                                               // 4  navigator.userAgent
    opts.scriptUrl || 'https://chatgpt.com/unauth-mweb/scripts/declarative-partial-updates-84ae4df35295.js', // 5
    opts.build || 'prod-c1a3f628dede56e778961b4eadb29bafa7653fe2', // 6
    'en-US',                                          // 7  navigator.language
    'en-US,en',                                       // 8  navigator.languages
    opts.random1 != null ? opts.random1 : Math.random(), // 9  Math.random()
    'storageBuckets\u2212[object StorageBucketManager]', // 10 navigator key probe
    '_lightweightWebPageView',                        // 11 document keys probe
    'performance',                                    // 12 window keys probe
    opts.perfNow != null ? opts.perfNow : 8826.699999999255, // 13 performance.now()
    opts.sessionId || crypto.randomUUID(),            // 14 session id
    opts.names != null ? opts.names : '',             // 15 acquisitionQueryParameterNames
    opts.hardwareConcurrency != null ? opts.hardwareConcurrency : 20, // 16
    opts.timeOrigin != null ? opts.timeOrigin : now + 0.4, // 17 performance.timeOrigin
    0, 0, 0, 0, 0, 0, 0,                              // 18..24
  ];
}

export function makeP(config) {
  return P_PREFIX + encode(config);
}

// Solve the proof of work for the seed/difficulty the server returned.
export function solveProof(seed, difficulty, baseConfig, maxAttempts = 5000000) {
  const cfg = baseConfig.slice();
  const started = Date.now();
  for (let nonce = 0; nonce < maxAttempts; nonce++) {
    cfg[3] = nonce;
    cfg[9] = Math.round(Date.now() - started); // the page writes rounded elapsed ms
    const enc = encode(cfg);
    const h = fnv1a32Hex(seed + enc);
    if (h.substring(0, difficulty.length) <= difficulty) {
      return { proof: PROOF_PREFIX + enc + PROOF_SUFFIX, nonce, hash: h };
    }
  }
  throw new Error('proof of work not solved in ' + maxAttempts + ' attempts');
}

export function decodeBlob(blob) {
  const prefix = blob.slice(0, 7);
  let body = blob.slice(7);
  if (body.endsWith(PROOF_SUFFIX)) body = body.slice(0, -PROOF_SUFFIX.length);
  const json = Buffer.from(body, 'base64').toString('utf8');
  return { prefix, config: JSON.parse(json) };
}
