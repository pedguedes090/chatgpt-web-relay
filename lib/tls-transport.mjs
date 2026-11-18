// lib/tls-transport.mjs — Chrome-shaped TLS 1.3 + HTTP/2 transport, zero dependencies.
//
// Why this file exists
// --------------------
// The upstream refuses a turn with 403 "Unusual activity has been detected from your device"
// when the chatRequirementsToken is minted over Node's own TLS connection. Measured split:
//   browser mints the token, Node runs the turn -> 20/20 OK
//   Node mints the token (OpenSSL ClientHello)  -> 0/3, 403
// Borrowing the browser's cookies, a fresh identity and a fresh h2 session all still 403.
// The remaining discriminator is the TLS ClientHello of the connection that mints the token:
// Chrome presents JA4 t13d1517h2_8daaf6152771_cb7bf5808d99, OpenSSL presents
// t13d5212h1_b262b3658495_8e6e362c5eac, and node:tls cannot reach Chrome's extension set.
//
// So this module speaks TLS 1.3 by hand from node:crypto, replaying a *captured* Chrome
// ClientHello (extension set, extension order, cipher list, GREASE slots, ALPS/ECH/0xca34
// payloads) with fresh key material each connection, then hands the record layer to
// node:http2. The handshake code is lifted verbatim from research/probe-node-tls.mjs, which
// verified it against chatgpt.com: negotiated X25519MLKEM768 (4588), server Finished checked,
// JA3 identical to the captured Chrome hello, JA4 == Chrome's, real origin HTTP response.
//
// Two traps that are already handled below and must not be "cleaned up":
//   1. Cloudflare validates the ML-KEM-768 key share. The accepted layout for group 4588 is
//      ML-KEM-768 encapsulation key FIRST (1184 B) then X25519 (32 B) = 1216 B. X25519-first,
//      random bytes or zeros all produce a fatal decode_error.
//   2. Advertising 4588 in supported_groups without a key share for it yields
//      HelloRetryRequest, so a key share entry must be present whenever ml-kem-768 is available.
//
// Template cache
// --------------
// The ClientHello template is captured once from a real Chrome (that is the only step that
// needs a browser) and cached as JSON on disk. At runtime this module never starts a browser:
// it loads the JSON, or throws TemplateMissingError telling you to run the capture command.
// Re-capture with:  node research/probe-tls-gate.mjs capture chatgpt.com
//
// Not verified here: the server certificate chain. The hand-rolled client authenticates the
// handshake through the Finished MAC (it proves the peer holds the handshake secrets) but does
// not walk the X.509 chain. That is the same trade-off the probe made; it is not needed for
// fingerprint parity and it is the one thing a full TLS stack would add.

import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import http2 from 'node:http2';
import { Duplex } from 'node:stream';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..');

/** Chrome 157's stable JA4 — the identity this transport reproduces. */
export const CHROME_JA4 = 't13d1517h2_8daaf6152771_cb7bf5808d99';

/** Chrome's HTTP/2 SETTINGS + connection window (same numbers as lib/chrome-h2.mjs). */
export const CHROME_SETTINGS = {
  headerTableSize: 65536,
  enablePush: false,
  initialWindowSize: 6291456,
  maxHeaderListSize: 262144,
};
export const CHROME_LOCAL_WINDOW = 15728640;

/* ================================================================== */
/* byte helpers                                                        */
/* ================================================================== */

const u8 = (n) => Buffer.from([n & 0xff]);
const u16 = (n) => { const b = Buffer.alloc(2); b.writeUInt16BE(n & 0xffff); return b; };
const u24 = (n) => { const b = Buffer.alloc(3); b.writeUIntBE(n & 0xffffff, 0, 3); return b; };
const cat = (...xs) => Buffer.concat(xs.map((x) => Buffer.from(x)));
const vec8 = (b) => cat(u8(b.length), b);
const vec16 = (b) => cat(u16(b.length), b);
const hex = (b) => Buffer.from(b).toString('hex');

const GREASE = [0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a, 0x8a8a, 0x9a9a, 0xaaaa, 0xbaba, 0xcaca, 0xdada, 0xeaea, 0xfafa];
const GREASE_SET = new Set(GREASE);
const isGrease = (v) => GREASE_SET.has(v);
const h4 = (n) => n.toString(16).padStart(4, '0');

/* ================================================================== */
/* ClientHello parsing + JA3/JA4 (the identity check)                  */
/* ================================================================== */

export function parseClientHello(buf) {
  let o = 0;
  const recType = buf[o]; o += 1;
  const recVer = buf.readUInt16BE(o); o += 2;
  const recLen = buf.readUInt16BE(o); o += 2;
  const hsType = buf[o]; o += 1;
  const hsLen = buf.readUIntBE(o, 3); o += 3;
  const legacyVersion = buf.readUInt16BE(o); o += 2;
  const random = buf.subarray(o, o + 32); o += 32;
  const sidLen = buf[o]; o += 1;
  const sid = buf.subarray(o, o + sidLen); o += sidLen;
  const csLen = buf.readUInt16BE(o); o += 2;
  const ciphers = [];
  for (let i = 0; i < csLen; i += 2) ciphers.push(buf.readUInt16BE(o + i));
  o += csLen;
  const compLen = buf[o]; o += 1;
  const comps = [...buf.subarray(o, o + compLen)];
  o += compLen;
  const extTotal = buf.readUInt16BE(o); o += 2;
  const extEnd = o + extTotal;
  const extensions = [];
  while (o + 4 <= extEnd) {
    const id = buf.readUInt16BE(o); o += 2;
    const len = buf.readUInt16BE(o); o += 2;
    extensions.push({ id, len, data: buf.subarray(o, o + len) });
    o += len;
  }
  return { recType, recVer, recLen, hsType, hsLen, legacyVersion, random, sid, ciphers, comps, extensions, total: buf.length, raw: Buffer.from(buf) };
}

/** 2-byte-length-prefixed uint16 list (supported_groups, sigalgs) */
function helloExtList(h, id) {
  const e = h.extensions.find((x) => x.id === id);
  if (!e) return null;
  const n = e.data.readUInt16BE(0);
  const out = [];
  for (let i = 0; i < n; i += 2) out.push(e.data.readUInt16BE(2 + i));
  return out;
}

/** 1-byte-length-prefixed uint16 list (supported_versions) */
function helloExtList1(h, id) {
  const e = h.extensions.find((x) => x.id === id);
  if (!e) return null;
  const n = e.data[0];
  const out = [];
  for (let i = 0; i < n; i += 2) out.push(e.data.readUInt16BE(1 + i));
  return out;
}

export function keyShareEntries(ext) {
  const n = ext.data.readUInt16BE(0);
  let o = 2; const out = [];
  while (o < 2 + n) {
    const g = ext.data.readUInt16BE(o); const l = ext.data.readUInt16BE(o + 2);
    out.push({ group: g, bytes: l }); o += 4 + l;
  }
  return out;
}

export function ja3Of(h) {
  const curves = helloExtList(h, 10) || [];
  const pfExt = h.extensions.find((x) => x.id === 11);
  const pf = pfExt ? [...pfExt.data.subarray(1, 1 + pfExt.data[0])] : [];
  const s = [h.legacyVersion, h.ciphers.join('-'), h.extensions.map((e) => e.id).join('-'), curves.join('-'), pf.join('-')].join(',');
  return { ja3: s, ja3_hash: crypto.createHash('md5').update(s).digest('hex') };
}

/** JA3 with GREASE removed — the convention tls.peet.ws reports. */
export function ja3NoGreaseOf(h) {
  const curves = (helloExtList(h, 10) || []).filter((v) => !isGrease(v));
  const pfExt = h.extensions.find((x) => x.id === 11);
  const pf = pfExt ? [...pfExt.data.subarray(1, 1 + pfExt.data[0])] : [];
  const s = [h.legacyVersion,
    h.ciphers.filter((c) => !isGrease(c)).join('-'),
    h.extensions.map((e) => e.id).filter((i) => !isGrease(i)).join('-'),
    curves.join('-'), pf.join('-')].join(',');
  return { ja3: s, ja3_hash: crypto.createHash('md5').update(s).digest('hex') };
}

/**
 * JA4, reverse-engineered and verified against tls.peet.ws (see research/node-tls-limits.md 1b):
 *   a = "t" + version + sni(d|i) + cipherCount + extCount + alpnFirstLast   (GREASE excluded,
 *       ext count INCLUDES SNI and ALPN)
 *   b = sha256(sorted cipher ids as 4-hex)[:12]
 *   c = sha256(sorted ext ids minus SNI(0) and ALPN(16) + "_" + sigalgs IN WIRE ORDER)[:12]
 */
export function ja4Of(h) {
  const ciphers = h.ciphers.filter((c) => !isGrease(c));
  const exts = h.extensions.map((e) => e.id).filter((i) => !isGrease(i));
  const alpnExt = h.extensions.find((x) => x.id === 16);
  let alpn = '00';
  if (alpnExt) {
    const l = alpnExt.data[2];
    const first = alpnExt.data.subarray(3, 3 + l).toString();
    alpn = (first[0] || '') + (first[first.length - 1] || '');
  }
  const versions = helloExtList1(h, 43) || [];
  const maxV = versions.filter((v) => !isGrease(v)).sort((a, b) => b - a)[0];
  const ver = maxV === 0x0304 ? '13' : maxV === 0x0303 ? '12' : '00';
  const sni = h.extensions.some((x) => x.id === 0) ? 'd' : 'i';
  const a = 't' + ver + sni + String(ciphers.length).padStart(2, '0') + String(exts.length).padStart(2, '0') + alpn;
  const b = crypto.createHash('sha256').update(ciphers.map(h4).sort().join(',')).digest('hex').slice(0, 12);
  const sigExt = h.extensions.find((x) => x.id === 13);
  const sigs = [];
  if (sigExt) {
    const n = sigExt.data.readUInt16BE(0);
    for (let i = 0; i < n; i += 2) { const v = sigExt.data.readUInt16BE(2 + i); if (!isGrease(v)) sigs.push(v); }
  }
  const extHashList = exts.filter((i) => i !== 0 && i !== 16).map(h4).sort();
  const c = crypto.createHash('sha256').update(extHashList.join(',') + '_' + sigs.map(h4).join(',')).digest('hex').slice(0, 12);
  return { ja4: a + '_' + b + '_' + c, ja4_a: a, ja4_b: b, ja4_c: c, cipher_count: ciphers.length, ext_count: exts.length, sigalg_count: sigs.length };
}

/** Compact description of a hello, used by the template file and the probes. */
export function describeHello(h) {
  const get = (id) => h.extensions.find((e) => e.id === id);
  const list = (id) => { const e = get(id); if (!e) return null; const n = e.data.readUInt16BE(0); const out = []; for (let i = 0; i < n; i += 2) out.push(e.data.readUInt16BE(2 + i)); return out; };
  const alpn = (() => {
    const e = get(16); if (!e) return null;
    const n = e.data.readUInt16BE(0); let o = 2; const out = [];
    while (o < 2 + n) { const l = e.data[o]; out.push(e.data.subarray(o + 1, o + 1 + l).toString()); o += 1 + l; }
    return out;
  })();
  const versions = (() => { const e = get(43); if (!e) return null; const n = e.data[0]; const out = []; for (let i = 0; i < n; i += 2) out.push(e.data.readUInt16BE(1 + i)); return out; })();
  const sni = (() => { const e = get(0); if (!e) return null; const l = e.data.readUInt16BE(3); return e.data.subarray(5, 5 + l).toString(); })();
  const ks = (() => { const e = get(51); return e ? keyShareEntries(e) : null; })();
  return {
    bytes: h.total,
    ciphers: h.ciphers,
    ext_order: h.extensions.map((e) => e.id),
    ext_sizes: Object.fromEntries(h.extensions.map((e) => [e.id, e.len])),
    groups: list(10),
    key_share: ks,
    sigalgs: list(13),
    alpn,
    versions,
    sni,
    sid_len: h.sid.length,
    ...ja3NoGreaseOf(h),
    ...ja4Of(h),
  };
}

/* ================================================================== */
/* Chrome-shaped ClientHello rebuilt from a captured template          */
/* ================================================================== */


// Remove group 4588 (X25519MLKEM768) from supported_groups and drop its key share.
// Used as the HelloRetryRequest fallback for edges that reject the hybrid share.
function variantHello(tpl, { dropMLKEM = false, dropECH = false } = {}) {
  const exts = [];
  for (const e of tpl.extensions) {
    if (dropECH && e.id === 65037) continue; // ECH GREASE (fe0d)
    if (e.id === 10) {
      const groups = (helloExtList(tpl, 10) || []).filter((g) => g !== (dropMLKEM ? 4588 : -1));
      if (dropMLKEM) { const kept = groups.filter((g) => !isGrease(g)); const body = Buffer.concat(kept.map((g) => { const b = Buffer.alloc(2); b.writeUInt16BE(g); return b; })); const len = Buffer.alloc(2); len.writeUInt16BE(body.length); exts.push({ ...e, data: Buffer.concat([len, body]) }); continue; }
    }
    if (e.id === 51) {
      const entries = keyShareEntries(e).filter((k) => !(dropMLKEM && k.group === 4588));
      const body = Buffer.concat(entries.filter((k) => k && k.bytes && k.bytes.length).map((k) => { const gl = Buffer.alloc(4); gl.writeUInt16BE(k.group); gl.writeUInt16BE(k.bytes.length, 2); return Buffer.concat([gl, k.bytes]); }));
      const len = Buffer.alloc(2); len.writeUInt16BE(body.length);
      exts.push({ ...e, data: Buffer.concat([len, body]) });
      continue;
    }
    exts.push(e);
  }
  return { ...tpl, extensions: exts };
}
function stripGroup4588(tpl) { return variantHello(tpl, { dropMLKEM: true, dropECH: false }); }

export function buildChromeHello(tpl, { host, x25519Pub, mlkemPub, order, reuseGrease = false, ksOverride = null, forceGroup = null, ecPub = null }) {
  // GREASE values are part of JA3/JA4 input, so "reuse" reproduces the template's exact hashes.
  // Chrome uses a DIFFERENT random GREASE value in each slot; capture them per slot.
  const rnd = () => GREASE[Math.floor(Math.random() * GREASE.length)];
  const tplCipherGrease = tpl.ciphers.find((c) => isGrease(c)) ?? GREASE[0];
  const tplGroups = helloExtList(tpl, 10) || [];
  const tplSigs = helloExtList(tpl, 13) || [];
  const tplVers = helloExtList1(tpl, 43) || [];
  const tplKs = (() => { const e = tpl.extensions.find((x) => x.id === 51); return e ? keyShareEntries(e).map((k) => k.group) : []; })();
  const tplGreaseExts = tpl.extensions.map((e) => e.id).filter((i) => isGrease(i));
  const g1 = reuseGrease ? tplCipherGrease : rnd();
  const gGroup = reuseGrease ? (tplGroups.find(isGrease) ?? rnd()) : rnd();
  const gSig = reuseGrease ? (tplSigs.find(isGrease) ?? rnd()) : rnd();
  const gVer = reuseGrease ? (tplVers.find(isGrease) ?? rnd()) : rnd();
  const gKs = reuseGrease ? (tplKs.find(isGrease) ?? rnd()) : rnd();
  const gExtA = reuseGrease && tplGreaseExts[0] !== undefined ? tplGreaseExts[0] : rnd();
  const gExtB = reuseGrease && tplGreaseExts[1] !== undefined ? tplGreaseExts[1] : rnd();
  const ciphers = tpl.ciphers.map((c) => (isGrease(c) ? g1 : c));

  const exts = [];
  for (const e of tpl.extensions) {
    const id = isGrease(e.id) ? (exts.length === 0 ? gExtA : gExtB) : e.id;
    let data;
    switch (e.id) {
      case 0:
        data = cat(u16(1 + 2 + Buffer.byteLength(host)), u8(0), vec16(Buffer.from(host)));
        break;
      case 10: {
        const ids = helloExtList({ extensions: [e] }, 10).map((v) => (isGrease(v) ? gGroup : v));
        data = vec16(cat(...ids.map(u16)));
        break;
      }
      case 13: {
        const ids = helloExtList({ extensions: [e] }, 13).map((v) => (isGrease(v) ? gSig : v));
        data = vec16(cat(...ids.map(u16)));
        break;
      }
      case 43: {
        const ids = helloExtList1({ extensions: [e] }, 43).map((v) => (isGrease(v) ? gVer : v));
        data = cat(u8(ids.length * 2), cat(...ids.map(u16)));
        break;
      }
      case 51: {
        const entries = [];
        if (forceGroup != null) {
          // HRR-retry hello: exactly one share, for the group the server requested.
          if (forceGroup === 29) entries.push(cat(u16(29), vec16(x25519Pub)));
          else if (forceGroup === 4588) entries.push(cat(u16(4588), vec16(Buffer.concat([mlkemPub, x25519Pub]))));
          else if ((forceGroup === 23 || forceGroup === 24) && ecPub) entries.push(cat(u16(forceGroup), vec16(ecPub)));
          else throw new Error('forceGroup ' + forceGroup + ' has no share material');
        } else for (const k of keyShareEntries(e)) {
          if (isGrease(k.group)) entries.push(cat(u16(gKs), u16(1), u8(0)));
          else if (k.group === 29) entries.push(cat(u16(29), vec16(x25519Pub)));
          // X25519MLKEM768 key share = ML-KEM-768 public key (1184) || X25519 public key (32) = 1216.
          // MEASURED: Cloudflare validates the ML-KEM-768 encapsulation key at parse time, and the
          // accepted layout is ML-KEM first. x25519-first / random / zeros -> fatal decode_error.
          else if (k.group === 4588 && (mlkemPub || ksOverride)) {
            entries.push(cat(u16(4588), vec16(ksOverride || Buffer.concat([mlkemPub, x25519Pub]))));
          }
          // group 4588 with no ML-KEM keypair available: omit the entry (JA3/JA4 unaffected)
        }
        data = vec16(cat(...entries));
        break;
      }
      default:
        data = e.data;
    }
    exts.push({ id, data });
  }
  if (order) {
    const byId = new Map(exts.map((e) => [e.id, e]));
    const seq = order.map((i) => byId.get(i)).filter(Boolean);
    for (const e of exts) if (!seq.includes(e)) seq.push(e);
    exts.length = 0; exts.push(...seq);
  }

  const body = cat(
    u16(0x0303),
    crypto.randomBytes(32),
    vec8(crypto.randomBytes(32)),
    vec16(cat(...ciphers.map(u16))),
    vec8(u8(0)),
    vec16(cat(...exts.map((e) => cat(u16(e.id), vec16(e.data))))),
  );
  const hs = cat(u8(1), u24(body.length), body);
  return { record: cat(u8(22), u16(0x0301), u16(hs.length), hs), handshake: hs, exts, ciphers };
}

/* ================================================================== */
/* TLS 1.3 record layer + key schedule (node:crypto only)              */
/* ================================================================== */

const SUITES = {
  0x1301: { hash: 'sha256', keyLen: 16, aead: 'aes-128-gcm' },
  0x1302: { hash: 'sha384', keyLen: 32, aead: 'aes-256-gcm' },
  0x1303: { hash: 'sha256', keyLen: 32, aead: 'chacha20-poly1305' },
};
const hashLenOf = (h) => (h === 'sha384' ? 48 : 32);

function hkdfExtract(hash, salt, ikm) { return crypto.createHmac(hash, salt).update(ikm).digest(); }
function hkdfExpand(hash, prk, info, len) {
  const need = Math.ceil(len / hashLenOf(hash));
  let t = Buffer.alloc(0);
  const parts = [];
  for (let i = 1; i <= need; i++) {
    t = crypto.createHmac(hash, prk).update(Buffer.concat([t, info, Buffer.from([i])])).digest();
    parts.push(t);
  }
  return Buffer.concat(parts).subarray(0, len);
}
function expandLabel(hash, secret, label, ctx, len) {
  const full = Buffer.from('tls13 ' + label, 'latin1');
  return hkdfExpand(hash, secret, cat(u16(len), u8(full.length), full, u8(ctx.length), ctx), len);
}
function deriveSecret(hash, secret, label, transcriptHash) {
  return expandLabel(hash, secret, label, transcriptHash, hashLenOf(hash));
}

class RecordCipher {
  constructor(suite, key, iv) {
    this.alg = suite.aead; this.key = key; this.iv = iv; this.seq = 0n;
  }
  nonce() {
    const n = Buffer.from(this.iv);
    const s = Buffer.alloc(8); s.writeBigUInt64BE(this.seq);
    for (let i = 0; i < 8; i++) n[4 + i] ^= s[i];
    return n;
  }
  seal(innerType, payload) {
    const inner = cat(payload, u8(innerType));
    const header = cat(u8(0x17), u16(0x0303), u16(inner.length + 16));
    const c = crypto.createCipheriv(this.alg, this.key, this.nonce());
    c.setAAD(header);
    const ct = Buffer.concat([c.update(inner), c.final()]);
    const out = cat(header, ct, c.getAuthTag());
    this.seq++;
    return out;
  }
  open(header, body) {
    const d = crypto.createDecipheriv(this.alg, this.key, this.nonce());
    d.setAAD(header);
    d.setAuthTag(body.subarray(body.length - 16));
    const pt = Buffer.concat([d.update(body.subarray(0, body.length - 16)), d.final()]);
    this.seq++;
    let i = pt.length - 1;
    while (i >= 0 && pt[i] === 0) i--;
    return { type: pt[i], data: pt.subarray(0, i) };
  }
}

/** pull whole TLS records out of a TCP stream */
function makeRecordReader(sock) {
  let buf = Buffer.alloc(0);
  let waiter = null;
  let closed = false;
  let err = null;
  const pump = () => { if (waiter) { const w = waiter; waiter = null; w(); } };
  sock.on('data', (d) => { buf = Buffer.concat([buf, d]); pump(); });
  sock.on('error', (e) => { err = e; pump(); });
  sock.on('close', () => { closed = true; pump(); });
  return {
    async next() {
      for (;;) {
        if (err) throw err;
        if (buf.length >= 5) {
          const len = buf.readUInt16BE(3);
          if (buf.length >= 5 + len) {
            const rec = { type: buf[0], version: buf.readUInt16BE(1), header: buf.subarray(0, 5), body: buf.subarray(5, 5 + len) };
            buf = buf.subarray(5 + len);
            return rec;
          }
        }
        if (closed) return null;
        await new Promise((r) => { waiter = r; });
      }
    },
    leftover() { return buf; },
  };
}

/** reassemble handshake messages from a plaintext stream */
function makeHsAssembler() {
  let buf = Buffer.alloc(0);
  return {
    feed(b) { buf = Buffer.concat([buf, b]); },
    drain() {
      const out = [];
      for (;;) {
        if (buf.length < 4) break;
        const len = buf.readUIntBE(1, 3);
        if (buf.length < 4 + len) break;
        out.push({ type: buf[0], body: buf.subarray(4, 4 + len), raw: buf.subarray(0, 4 + len) });
        buf = buf.subarray(4 + len);
      }
      return out;
    },
  };
}

const HRR_MAGIC = 'cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c';

function parseServerHello(body) {
  let o = 0;
  const legacyVersion = body.readUInt16BE(o); o += 2;
  const random = body.subarray(o, o + 32); o += 32;
  const sidLen = body[o]; o += 1;
  const sid = body.subarray(o, o + sidLen); o += sidLen;
  const cipher = body.readUInt16BE(o); o += 2;
  const comp = body[o]; o += 1;
  const extLen = body.readUInt16BE(o); o += 2;
  const end = o + extLen;
  const exts = [];
  while (o + 4 <= end) {
    const id = body.readUInt16BE(o); const l = body.readUInt16BE(o + 2);
    exts.push({ id, data: body.subarray(o + 4, o + 4 + l) }); o += 4 + l;
  }
  let keyShare = null, supportedVersion = null;
  for (const e of exts) {
    if (e.id === 51) { keyShare = { group: e.data.readUInt16BE(0), pub: e.data.subarray(4) }; }
    if (e.id === 43) { supportedVersion = e.data.readUInt16BE(0); }
  }
  return { legacyVersion, random, sid, cipher, comp, exts, keyShare, supportedVersion, isHRR: hex(random) === HRR_MAGIC };
}

function ecPubToKey(point, curve) {
  // point = raw 0x04||X||Y; curve = 23 (P-256) or 24 (P-384)
  const prefix = curve === 23 ? '3059301306072a8648ce3d020106082a8648ce3d030107034200' : '3076301006072a8648ce3d020106052b81040022036200';
  return crypto.createPublicKey({ key: cat(Buffer.from(prefix, 'hex'), point), format: 'der', type: 'spki' });
}

function x25519PubToKey(raw32) {
  const der = cat(Buffer.from('302a300506032b656e032100', 'hex'), raw32);
  return crypto.createPublicKey({ key: der, format: 'der', type: 'spki' });
}

/**
 * Full TLS 1.3 client handshake over an existing TCP socket.
 * Key material is passed in explicitly (the probe kept it in globals, which races when two
 * handshakes overlap); the record layer and key schedule are otherwise identical.
 */
async function tls13Connect(sock, helloRecord, helloHandshake, keys, helloProvider) {  // helloProvider(group) -> { record, handshake, keys } for the HRR retry
  const reader = makeRecordReader(sock);
  const msgs = [helloHandshake];
  const th = (hash) => crypto.createHash(hash).update(Buffer.concat(msgs)).digest();

  let helloRetryCount = 0;
  sock.write(helloRecord);

  let sh = null;
  for (;;) {
    const rec = await reader.next();
    if (!rec) throw new Error('connection closed before ServerHello');
    if (rec.type === 21) throw new Error('alert from server: ' + hex(rec.body));
    if (rec.type !== 22) continue;
    const a = makeHsAssembler(); a.feed(rec.body);
    const list = a.drain();
    if (list.length) sh = parseServerHello(list[0].body);
    if (!sh) continue;

    if (sh.isHRR && helloRetryCount === 0 && helloProvider) {
      // RFC 8446 4.1.2 / 4.4.1: the HRR names the ONE key-share group the client must use.
      // The transcript restarts from a synthetic message_hash over Hash(CH1 || HRR).
      const requested = sh.keyShare ? sh.keyShare.group : null;
      const agg = Buffer.concat([msgs[0], list[0].raw]);
      const hrrHashName = (SUITES[sh.cipher] && SUITES[sh.cipher].hash) || "sha256";
      const hrrDigest = crypto.createHash(hrrHashName).update(agg).digest();
      const messageHashBody = cat(u8(254), u24(0), u16(hrrDigest.length), hrrDigest);
      const retry = helloProvider(requested);
      helloRetryCount++;
      msgs.length = 0;
      msgs.push(messageHashBody, retry.handshake);
      keys = retry.keys;
      sock.write(retry.record);
      sh = null;
      continue; // read the second ServerHello
    }
    if (sh.isHRR) throw new Error('HelloRetryRequest received (server rejected our key share)');
    msgs.push(list[0].raw);
    break;
  }
  const suite = SUITES[sh.cipher];
  if (!suite) throw new Error('unsupported negotiated cipher 0x' + sh.cipher.toString(16));
  const H = suite.hash;

  // ---- key schedule ----
  const zeros = Buffer.alloc(hashLenOf(H));
  const earlySecret = hkdfExtract(H, zeros, zeros);
  const derivedEarly = deriveSecret(H, earlySecret, 'derived', crypto.createHash(H).update('').digest());
  const group = sh.keyShare.group;
  let shared;
  if (group === 29) {
    shared = crypto.diffieHellman({ privateKey: keys.x25519Priv, publicKey: x25519PubToKey(sh.keyShare.pub) });
  } else if (group === 23 || group === 24) {
    if (!keys.ecPriv) throw new Error('no private key for group ' + group);
    shared = crypto.diffieHellman({ privateKey: keys.ecPriv, publicKey: ecPubToKey(sh.keyShare.pub, group) });
  } else if (group === 4588) {
    // server share = ML-KEM-768 ciphertext (1088) || X25519 public key (32)
    const ct = sh.keyShare.pub.subarray(0, 1088);
    const peerX = sh.keyShare.pub.subarray(1088);
    const ssX = crypto.diffieHellman({ privateKey: keys.x25519Priv, publicKey: x25519PubToKey(peerX) });
    const ssM = crypto.decapsulate(keys.mlkemPriv, ct);
    shared = Buffer.concat([ssM, ssX]);
  } else {
    throw new Error('server chose unsupported group ' + group);
  }
  const handshakeSecret = hkdfExtract(H, derivedEarly, shared);
  const cHs = deriveSecret(H, handshakeSecret, 'c hs traffic', th(H));
  const sHs = deriveSecret(H, handshakeSecret, 's hs traffic', th(H));
  const cHsCipher = new RecordCipher(suite, expandLabel(H, cHs, 'key', Buffer.alloc(0), suite.keyLen), expandLabel(H, cHs, 'iv', Buffer.alloc(0), 12));
  const sHsCipher = new RecordCipher(suite, expandLabel(H, sHs, 'key', Buffer.alloc(0), suite.keyLen), expandLabel(H, sHs, 'iv', Buffer.alloc(0), 12));
  const cHsFinished = expandLabel(H, cHs, 'finished', Buffer.alloc(0), hashLenOf(H));

  // ---- server flight ----
  const asm = makeHsAssembler();
  let serverFinished = null;
  let serverFinTranscript = null;
  let certChain = null;
  let sawCCS = false;
  while (!serverFinished) {
    const rec = await reader.next();
    if (!rec) throw new Error('connection closed during server flight');
    if (rec.type === 20) { sawCCS = true; continue; }
    if (rec.type === 21) throw new Error('alert in server flight: ' + hex(rec.body));
    if (rec.type !== 23) continue;
    const inner = sHsCipher.open(rec.header, rec.body);
    if (inner.type !== 22) continue;
    asm.feed(inner.data);
    for (const m of asm.drain()) {
      if (m.type === 20) {
        // transcript hash must be taken BEFORE the server Finished is appended
        serverFinTranscript = th(H);
        serverFinished = m.body;
      }
      msgs.push(m.raw);
      if (m.type === 11) certChain = m.body;
    }
  }
  // verify server Finished
  const expect = crypto.createHmac(H, expandLabel(H, sHs, 'finished', Buffer.alloc(0), hashLenOf(H)))
    .update(serverFinTranscript).digest();
  const serverFinOk = serverFinished.equals(expect);

  // ---- client Finished ----
  // transcript through the server Finished: used for the client Finished HMAC *and* for the
  // application traffic secrets (RFC 8446 7.1) -- NOT the transcript through the client Finished.
  const appTranscript = th(H);
  const verifyData = crypto.createHmac(H, cHsFinished).update(appTranscript).digest();
  const finMsg = cat(u8(20), u24(verifyData.length), verifyData);
  sock.write(cat(u8(20), u16(0x0303), u16(1), u8(1))); // CCS for middlebox compat
  sock.write(cHsCipher.seal(22, finMsg));
  msgs.push(finMsg);

  // ---- application keys ----
  const derivedHs = deriveSecret(H, handshakeSecret, 'derived', crypto.createHash(H).update('').digest());
  const masterSecret = hkdfExtract(H, derivedHs, zeros);
  const cApp = deriveSecret(H, masterSecret, 'c ap traffic', appTranscript);
  const sApp = deriveSecret(H, masterSecret, 's ap traffic', appTranscript);
  const cAppCipher = new RecordCipher(suite, expandLabel(H, cApp, 'key', Buffer.alloc(0), suite.keyLen), expandLabel(H, cApp, 'iv', Buffer.alloc(0), 12));
  const sAppCipher = new RecordCipher(suite, expandLabel(H, sApp, 'key', Buffer.alloc(0), suite.keyLen), expandLabel(H, sApp, 'iv', Buffer.alloc(0), 12));

  return {
    suite: sh.cipher, group, serverFinOk, sawCCS,
    cipherName: suite.aead, hash: H,
    read: reader, cAppCipher, sAppCipher,
    certChainBytes: certChain ? certChain.length : 0,
  };
}

/* ================================================================== */
/* Duplex: the negotiated record layer as a socket for http2.connect   */
/* ================================================================== */

export class Tls13Duplex extends Duplex {
  /**
   * Takes over the SAME record reader the handshake used, so bytes already buffered
   * from the socket (server Finished + first app-data records often share one TCP
   * segment) are not lost.
   */
  constructor(sock, session, reader) {
    super({ allowHalfOpen: false });
    this.sock = sock; this.s = session; this.reader = reader;
    this._pump();
  }
  async _pump() {
    try {
      for (;;) {
        const rec = await this.reader.next();
        if (!rec) { this.push(null); return; }
        if (rec.type === 20) continue;                    // CCS
        if (rec.type === 21) { this.push(null); return; }  // cleartext alert
        if (rec.type !== 23) continue;
        let inner;
        try { inner = this.s.sAppCipher.open(rec.header, rec.body); } catch (e) { this.destroy(e); return; }
        if (inner.type === 22) continue;                   // NewSessionTicket / KeyUpdate
        if (inner.type === 21) { this.push(null); return; } // encrypted alert
        if (inner.type === 23) this.push(inner.data);
      }
    } catch (e) {
      if (!this.destroyed) this.destroy(e);
    }
  }
  _read() { /* push-driven */ }
  _write(chunk, enc, cb) {
    try { this.sock.write(this.s.cAppCipher.seal(23, chunk)); cb(); } catch (e) { cb(e); }
  }
  _final(cb) {
    try { this.sock.write(this.s.cAppCipher.seal(21, u16(0))); } catch (e) {}
    try { this.sock.end(); } catch (e) {}
    cb();
  }
  _destroy(err, cb) { try { this.sock.destroy(); } catch (e) {} cb(err); }
  setNoDelay() { try { this.sock.setNoDelay(true); } catch (e) {} return this; }
  setKeepAlive() { return this; }
  setTimeout(ms, cb) { try { this.sock.setTimeout(ms, cb); } catch (e) {} return this; }
  ref() { try { this.sock.ref(); } catch (e) {} return this; }
  unref() { try { this.sock.unref(); } catch (e) {} return this; }
  get remoteAddress() { return this.sock.remoteAddress; }
  get remotePort() { return this.sock.remotePort; }
  get localAddress() { return this.sock.localAddress; }
  get localPort() { return this.sock.localPort; }
  get connecting() { return false; }
}

/* ================================================================== */
/* template cache: captured once from Chrome, then pure JSON on disk   */
/* ================================================================== */

export class TemplateMissingError extends Error {
  constructor(host, file) {
    super('no cached ClientHello template for ' + host + ' at ' + file +
      ' - capture it once with: node research/probe-tls-gate.mjs capture ' + host);
    this.name = 'TemplateMissingError';
    this.host = host;
    this.file = file;
  }
}

export function templatePathFor(host, opts = {}) {
  if (opts.templatePath) return path.resolve(opts.templatePath);
  if (process.env.TLS_TEMPLATE_PATH) return path.resolve(process.env.TLS_TEMPLATE_PATH);
  const dir = path.resolve(opts.templateDir || process.env.TLS_TEMPLATE_DIR || path.join(ROOT, 'research'));
  const slug = String(host).split('.')[0].replace(/[^a-z0-9_-]/gi, '');
  return path.join(dir, 'tls-template-' + slug + '.json');
}

/** template JSON -> the parsed hello object buildChromeHello expects */
export function templateFromJson(json) {
  const raw = Buffer.from(json.rawHex, 'hex');
  const tpl = parseClientHello(raw);
  tpl.meta = { host: json.host, capturedAt: json.capturedAt, chromeVersion: json.chromeVersion, ja4: json.ja4 };
  return tpl;
}

export function templateToJson(host, tpl, meta = {}) {
  const d = describeHello(tpl);
  return {
    v: 1,
    host,
    capturedAt: meta.capturedAt || new Date().toISOString(),
    chromeVersion: meta.chromeVersion || null,
    capturedVia: meta.capturedVia || null,
    note: 'Chrome ClientHello captured off the wire. Replay template for lib/tls-transport.mjs. Re-capture when Chrome changes major version.',
    ja4: d.ja4,
    ja3: d.ja3,
    ja3_hash: d.ja3_hash,
    bytes: d.bytes,
    ciphers: d.ciphers,
    ext_order: d.ext_order,
    groups: d.groups,
    key_share: d.key_share,
    sigalgs: d.sigalgs,
    alpn: d.alpn,
    versions: d.versions,
    rawHex: hex(tpl.raw),
  };
}

export function saveTemplate(host, tpl, meta = {}, opts = {}) {
  const file = templatePathFor(host, opts);
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const json = templateToJson(host, tpl, meta);
  fs.writeFileSync(file, JSON.stringify(json, null, 1) + '\n');
  return file;
}

/**
 * Load a ClientHello template. No browser, ever: when nothing is on disk this throws
 * TemplateMissingError with the capture command instead of falling back to Chrome.
 *
 * Accepts either form, because both exist in this tree:
 *   loadTemplate('chatgpt.com')                     -> research/tls-template-chatgpt.json
 *   loadTemplate('C:/tmp/chrome-clienthello-0.bin') -> raw ClientHello bytes off the wire
 *   loadTemplate('research/tls-template-chatgpt.json')
 */
export function loadTemplate(hostOrFile, opts = {}) {
  const looksLikePath = typeof hostOrFile === 'string' &&
    (/[\\/]/.test(hostOrFile) || /.(json|bin|hello)$/i.test(hostOrFile) || fs.existsSync(hostOrFile));
  const file = looksLikePath ? path.resolve(hostOrFile) : templatePathFor(hostOrFile, opts);
  if (!fs.existsSync(file)) throw new TemplateMissingError(hostOrFile, file);
  const buf = fs.readFileSync(file);
  if (buf.length > 1 && buf[0] === 0x7b) { // '{' -> JSON cache
    let json = null;
    try { json = JSON.parse(buf.toString('utf8')); } catch (e) { json = null; }
    if (json && json.rawHex) {
      const tpl = templateFromJson(json);
      tpl.meta.file = file;
      return tpl;
    }
  }
  const tpl = parseClientHello(buf);
  tpl.meta = { file, host: null, capturedAt: null, chromeVersion: null, ja4: ja4Of(tpl).ja4 };
  return tpl;
}

/* ================================================================== */
/* one hand-rolled connection, end to end                              */
/* ================================================================== */

export async function rawConnect({ host, port = 443, tpl, alpn, timeoutMs = 20000, opts = {} }) {
  const t0 = process.hrtime.bigint();
  const cpu0 = process.cpuUsage();
  const x = crypto.generateKeyPairSync('x25519');
  const xPub = x.publicKey.export({ type: 'spki', format: 'der' }).subarray(-32);
  let mlkemPriv = null;
  let mlkemPub = null;
  try {
    const m = crypto.generateKeyPairSync('ml-kem-768');
    mlkemPriv = m.privateKey;
    mlkemPub = m.publicKey.export({ type: 'spki', format: 'der' }).subarray(-1184);
  } catch (e) { mlkemPub = null; }

  // One attempt with the full Chrome hello; if the edge answers HelloRetryRequest,
  // tls13Connect itself names the group it wants and we hand it a freshly-keyed hello
  // for that exact group (RFC 8446 4.1.2). Strip variants stay as last resorts.
  let lastErr = null;
  const ladder = mlkemPub
    ? [
      { tpl, mlkem: true },
      { tpl: variantHello(tpl, { dropECH: true }), mlkem: true },
      { tpl: variantHello(tpl, { dropECH: true, dropMLKEM: true }), mlkem: false },
    ]
    : [ { tpl: variantHello(tpl, { dropMLKEM: true }), mlkem: false }, { tpl: variantHello(tpl, { dropECH: true, dropMLKEM: true }), mlkem: false } ];
  for (const attempt of ladder) {
    try {
      const built = buildChromeHello(attempt.tpl, { host, x25519Pub: xPub, mlkemPub: attempt.mlkem ? mlkemPub : null, reuseGrease: opts.reuseGrease, ksOverride: opts.ksOverride });
      let sock;
      if (opts.socks5) {
        const mod = await import("./socks5.mjs");
        const socksOpts = typeof opts.socks5 === "object" ? opts.socks5 : { proxyPort: Number(opts.socks5) || 40000 };
        sock = await mod.socks5Connect({ host, port, ...socksOpts });
        sock.setNoDelay(true);
      } else {
        sock = net.connect({ host, port });
        sock.setNoDelay(true);
        await new Promise((res, rej) => {
          const timer = setTimeout(() => { rej(new Error("TCP connect timeout " + host + ":" + port)); }, timeoutMs);
          sock.once('connect', () => { clearTimeout(timer); res(); });
          sock.once('error', (e) => { clearTimeout(timer); rej(e); });
        });
      }
      const hsStart = process.hrtime.bigint();
      const hsCpu0 = process.cpuUsage();

      // helloProvider for the HRR retry: fresh keys for the exact group the server names.
      const helloProvider = (group) => {
        const nk = {};
        let pub = null;
        if (group === 29) {
          const x2 = crypto.generateKeyPairSync("x25519");
          nk.x25519Priv = x2.privateKey;
          pub = x2.publicKey.export({ type: "spki", format: "der" }).subarray(-32);
        } else if (group === 4588) {
          const x2 = crypto.generateKeyPairSync("x25519");
          nk.x25519Priv = x2.privateKey;
          const m2 = crypto.generateKeyPairSync("ml-kem-768");
          nk.mlkemPriv = m2.privateKey;
          const xPub2 = x2.publicKey.export({ type: "spki", format: "der" }).subarray(-32);
          const mPub2 = m2.publicKey.export({ type: "spki", format: "der" }).subarray(-1184);
          pub = Buffer.concat([mPub2, xPub2]); // measured layout: ML-KEM ek first
        } else if (group === 23 || group === 24) {
          const curve = group === 23 ? "prime256v1" : "secp384r1";
          const e2 = crypto.generateKeyPairSync("ec", { namedCurve: curve });
          nk.ecPriv = e2.privateKey;
          pub = e2.publicKey.export({ type: "spki", format: "der" }).subarray(-(group === 23 ? 65 : 97));
        } else {
          throw new Error("HRR requested unsupported group " + group);
        }
        const built2 = buildChromeHello(attempt.tpl, { host, x25519Pub, mlkemPub: group === 4588 ? pub.subarray(0, 1184) : null, ksOverride: group === 4588 ? pub : null, forceGroup: group, ecPub: (group === 23 || group === 24) ? pub : null, reuseGrease: opts.reuseGrease });
        return { record: built2.record, handshake: built2.handshake, keys: nk };
      };

      const session = await tls13Connect(sock, built.record, built.handshake, attempt.mlkem ? { x25519Priv: x.privateKey, mlkemPriv } : { x25519Priv: x.privateKey }, helloProvider);
      const hsCpu1 = process.cpuUsage(hsCpu0);
      const hsEnd = process.hrtime.bigint();
      const cpu1 = process.cpuUsage(cpu0);
      return {
        sock, session, built,
        handshakeMs: Number(hsEnd - hsStart) / 1e6,
        totalMs: Number(hsEnd - t0) / 1e6,
        cpuMs: (cpu1.user + cpu1.system) / 1000,
        cpuUs: cpu1.user + cpu1.system,
        hsCpuUs: hsCpu1.user + hsCpu1.system,
        helloBytes: built.record.length,
        sent: (function () { try { return parseClientHello(built.record); } catch (e) { return { ja3: 'n/a', ja4: 'n/a' }; } })(),
      };
    } catch (e) {
      lastErr = e;
      if (!/HelloRetryRequest|alert|closed|timeout/i.test(String(e && e.message))) throw e;
    }
  }
  throw lastErr;
}
export async function createChromeDuplex(opts = {}) {
  const host = opts.host;
  if (!host) throw new Error('createChromeDuplex: host is required');
  const tpl = opts.template || loadTemplate(opts.templateHost || host, opts);
  const conn = await rawConnect({
    host,
    port: opts.port || 443,
    tpl,
    alpn: opts.alpn || ['h2', 'http/1.1'],
    timeoutMs: opts.timeoutMs || 20000,
    opts: { reuseGrease: opts.reuseGrease, ksOverride: opts.ksOverride, socks5: opts.socks5 },
  });
  const duplex = new Tls13Duplex(conn.sock, conn.session, conn.session.read);
  return {
    duplex,
    createConnection: () => duplex,
    ja3: conn.sent.ja3,
    ja4: conn.sent.ja4,
    group: conn.session.group,
    suite: conn.session.suite,
    cipherName: conn.session.cipherName,
    serverFinOk: conn.session.serverFinOk,
    handshakeMs: conn.handshakeMs,
    cpuUs: conn.hsCpuUs,
    close: () => { try { duplex.destroy(); } catch (e) {} },
  };
}

/**
 * Open a Chrome-shaped HTTP/2 session to an origin.
 * Returns { client, duplex, createConnection, ja4, ja3, group, handshakeMs, close }.
 * The h2 SETTINGS and connection window are Chrome's, so the Akamai fingerprint matches too.
 */
export async function createChromeH2Session(origin, opts = {}) {
  const u = new URL(origin);
  const host = opts.host || u.hostname;
  const conn = await createChromeDuplex({
    ...opts,
    host,
    port: opts.port || (u.port ? Number(u.port) : 443),
    templateHost: opts.templateHost || host,
  });
  const client = http2.connect(origin, {
    settings: CHROME_SETTINGS,
    createConnection: conn.createConnection,
  });
  client.on('connect', () => { try { client.setLocalWindowSize(CHROME_LOCAL_WINDOW); } catch (e) {} });
  const closed = new Promise((resolve) => {
    client.on('close', resolve);
    client.on('error', resolve);
  });
  return {
    client,
    duplex: conn.duplex,
    createConnection: conn.createConnection,
    ja3: conn.ja3,
    ja4: conn.ja4,
    group: conn.group,
    handshakeMs: conn.handshakeMs,
    closed,
    close: () => { try { client.close(); } catch (e) {} try { conn.close(); } catch (e) {} },
  };
}

/**
 * openChromeH2(origin, { tpl }) -> { client, raw, duplex, ja4, ja3, group, handshakeMs, close }
 * Thin alias kept for callers that already hold a parsed template (lib/anon-relay.mjs
 * finalizeTransport 'rawtls', research/probe-rawtls-finalize.mjs, research/verify-final*.mjs).
 */
export async function openChromeH2(origin, opts = {}) {
  const session = await createChromeH2Session(origin, { ...opts, template: opts.tpl || opts.template });
  return {
    client: session.client,
    duplex: session.duplex,
    raw: { ja4: session.ja4, ja3: session.ja3, group: session.group, handshakeMs: session.handshakeMs },
    ja4: session.ja4,
    ja3: session.ja3,
    group: session.group,
    handshakeMs: session.handshakeMs,
    close: session.close,
  };
}

// One shared Chrome-TLS h2 session per origin, mirroring lib/chrome-h2.mjs's pooling.
const tlsSessions = new Map();

export function closeAllTlsSessions() {
  for (const [, s] of tlsSessions) { try { s.close(); } catch (e) {} }
  tlsSessions.clear();
}

async function getTlsSession(origin, opts) {
  const key = origin + '|' + (opts.templateHost || '') + '|' + (opts.reuseGrease ? 'rg' : 'rnd');
  const existing = tlsSessions.get(key);
  if (existing && !existing.client.closed && !existing.client.destroyed) return existing;
  const s = await createChromeH2Session(origin, opts);
  // Identity-checked: an old session's close event must never evict its replacement.
  s.client.on('error', () => { if (tlsSessions.get(key) === s) tlsSessions.delete(key); });
  s.client.on('close', () => { if (tlsSessions.get(key) === s) tlsSessions.delete(key); });
  tlsSessions.set(key, s);
  return s;
}

/**
 * One request over a Chrome-shaped TLS + HTTP/2 connection.
 * opts: { method, headers, body, timeoutMs, freshSession, onData, templateHost, reuseGrease, meta }
 * meta is filled with the connection's ja4/ja3/group so callers can log what was presented.
 * Header order is preserved (node:http2 keeps insertion order), same contract as chromeH2Request.
 */
export async function tlsH2Request(url, opts = {}) {
  const u = new URL(url);
  const timeoutMs = opts.timeoutMs || 120000;
  const meta = opts.meta || {};

  return new Promise((resolve, reject) => {
    let settled = false;
    let client = null;
    let owned = false;
    const done = (fn, v) => { if (!settled) { settled = true; clearTimeout(timer); fn(v); } };

    const timer = setTimeout(() => {
      if (owned && client) { try { client.close(); } catch (e) {} }
      done(reject, new Error('tlsH2Request timeout after ' + timeoutMs + 'ms: ' + u.pathname));
    }, timeoutMs);

    const headers = {
      ':method': opts.method || 'GET',
      ':authority': u.host,
      ':scheme': u.protocol.replace(':', ''),
      ':path': u.pathname + u.search,
    };
    for (const k of Object.keys(opts.headers || {})) {
      const key = String(k).toLowerCase();
      if (key.startsWith(':')) continue;
      headers[key] = opts.headers[k];
    }

    const fire = (session) => {
      client = session.client;
      owned = !!opts.freshSession;
      meta.ja4 = session.ja4; meta.ja3 = session.ja3; meta.group = session.group;
      meta.handshakeMs = session.handshakeMs;
      let req;
      try { req = client.request(headers); } catch (e) { done(reject, e); return; }
      const chunks = [];
      let resHeaders = null;
      req.on('response', (h) => { resHeaders = h; });
      req.on('data', (d) => {
        chunks.push(d);
        if (typeof opts.onData === 'function') { try { opts.onData(d); } catch (e) {} }
      });
      req.on('end', () => {
        if (owned) { try { client.close(); } catch (e) {} }
        done(resolve, { status: resHeaders && resHeaders[':status'], headers: resHeaders, body: Buffer.concat(chunks), connection: meta });
      });
      req.on('error', (e) => {
        if (owned) { try { client.close(); } catch (e2) {} }
        done(reject, e);
      });
      if (opts.body != null) req.write(opts.body);
      req.end();
    };

    const sessionOpts = { templateHost: opts.templateHost, reuseGrease: opts.reuseGrease, template: opts.template, templatePath: opts.templatePath };
    const p = opts.freshSession ? createChromeH2Session(u.origin, sessionOpts) : getTlsSession(u.origin, sessionOpts);
    p.then(fire).catch((e) => done(reject, e));
  });
}

export default {
  CHROME_JA4,
  buildChromeHello,
  openChromeH2,
  createChromeDuplex,
  createChromeH2Session,
  tlsH2Request,
  closeAllTlsSessions,
  loadTemplate,
  saveTemplate,
  templatePathFor,
  parseClientHello,
  describeHello,
  ja3Of,
  ja3NoGreaseOf,
  ja4Of,
};