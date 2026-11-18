// Port of the chatgpt.com "turnstile" enforcement-token VM (unauth-mweb).
//
// The page ships a tiny register VM whose program is XOR-obfuscated with the
// sentinel "p" token. It computes the enforcement token locally -- there is no
// Cloudflare widget involved when the prepare response carries turnstile.dx.
//
// Registers are plain Map entries; instructions are [op, ...argRegisters].

// Portable across Node and the browser (the VM is also run in-page for validation).
const hasBuffer = typeof Buffer !== 'undefined';
const atob = hasBuffer
  ? (s) => {
      const t = String(s);
      if (/[^A-Za-z0-9+/=]/.test(t)) throw new Error('InvalidCharacterError');
      if (t.length % 4 === 1 || /=/.test(t.slice(0, -2))) throw new Error('InvalidCharacterError');
      return Buffer.from(t, 'base64').toString('latin1');
    }
  : (s) => globalThis.atob(String(s));
const btoa = hasBuffer
  ? (s) => {
      const t = String(s);
      for (let i = 0; i < t.length; i++) if (t.charCodeAt(i) > 255) throw new Error('InvalidCharacterError');
      return Buffer.from(t, 'latin1').toString('base64');
    }
  : (s) => globalThis.btoa(String(s));

// A value that answers every property/method access with itself, so the VM's
// fingerprint probes never throw on a host that lacks the real browser API.
function makeUniversal(opts) {
  opts = opts || {};
  const fn = function () { return uni; };
  const uni = new Proxy(fn, {
    get(t, k) {
      if (k === 'length') return 0;
      // A thenable makes await() chain through to a plausible value instead of
      // resolving to this proxy (whose String() is empty, which shortened the payload).
      if (k === 'then') {
        return opts.thenValue !== undefined
          ? (resolve) => { resolve(opts.thenValue); }
          : undefined;
      }
      if (k === Symbol.toPrimitive) return () => '';
      if (k === 'toString') return () => '';
      if (k === 'valueOf') return () => 0;
      if (k === Symbol.iterator) return function* () {};
      return uni;
    },
    apply() { return uni; },
    construct() { return uni; },
  });
  return uni;
}
const UNIVERSAL = makeUniversal({});

// A DOM element stand-in. Unknown members resolve to callables so op 24
// (obj[key].bind(obj)) never throws on a host without a real DOM.
function makeElement() {
  const base = {
    style: {},
    dataset: {},
    width: 300,
    height: 150,
    clientWidth: 300,
    clientHeight: 150,
    setAttribute: () => {},
    getAttribute: () => null,
    appendChild: () => {},
    removeChild: () => {},
    remove: () => {},
    addEventListener: () => {},
    removeEventListener: () => {},
    getBoundingClientRect: () => ({ width: 300, height: 150, top: 0, left: 0, right: 300, bottom: 150, x: 0, y: 0 }),
    getContext: () => ({
      getExtension: (name) => (String(name) === 'WEBGL_debug_renderer_info' ? { UNMASKED_VENDOR_WEBGL: 37445, UNMASKED_RENDERER_WEBGL: 37446 } : null),
      getParameter: (p) => {
        if (p === 37445) return 'Google Inc. (NVIDIA)';
        if (p === 37446) return 'ANGLE (NVIDIA, NVIDIA GeForce RTX 5060 (0x00002D05) Direct3D11 vs_5_0 ps_5_0, D3D11)';
        return '';
      },
      getSupportedExtensions: () => ['WEBGL_debug_renderer_info'],
      canvas: { width: 300, height: 150 },
    }),
    toDataURL: () => 'data:,',
  };
  const callable = () => undefined;
  // NOTE: no `has` trap. With has(){return true}, `'then' in el` is true, the VM treats the
  // element as a thenable, awaits it, and never reaches getContext/getBoundingClientRect —
  // which silently blanked the WebGL and rect payload fields (~300 chars of the token).
  return new Proxy(base, {
    get(t, k) {
      if (k === 'then') return undefined;
      if (k in t) return t[k];
      if (typeof k === 'symbol') return undefined;
      return callable;
    },
  });
}

// Object.keys(localStorage) must return the stored KEYS, not the method names.
function makeStorage(initial) {
  const data = new Map(Object.entries(initial || {}));
  const api = {
    getItem: (k) => (data.has(String(k)) ? data.get(String(k)) : null),
    setItem: (k, v) => { data.set(String(k), String(v)); },
    removeItem: (k) => { data.delete(String(k)); },
    clear: () => data.clear(),
    key: (i) => [...data.keys()][i] ?? null,
  };
  return new Proxy({}, {
    get(_t, k) {
      if (k === 'length') return data.size;
      if (k in api) return api[k];
      if (typeof k === 'symbol') return undefined;
      return data.has(String(k)) ? data.get(String(k)) : undefined;
    },
    set(_t, k, v) { data.set(String(k), String(v)); return true; },
    has(_t, k) { return k === 'length' || k in api || data.has(String(k)); },
    ownKeys() { return [...data.keys()]; },
    getOwnPropertyDescriptor(_t, k) {
      return data.has(String(k))
        ? { value: data.get(String(k)), enumerable: true, configurable: true, writable: true }
        : undefined;
    },
    deleteProperty(_t, k) { data.delete(String(k)); return true; },
  });
}

// The VM reaches browser globals through register 10. Anything not explicitly
// shimmed falls through to the Node global, so Reflect/Object/JSON/Math work.
export function makeWindowShim(opts = {}) {
  const ua = opts.userAgent || 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36';
  const own = {
    navigator: {
      userAgent: ua,
      language: 'en-US',
      languages: ['en-US', 'en'],
      hardwareConcurrency: 20,
      platform: 'Win32',
      vendor: 'Google Inc.',
      webdriver: false,
      maxTouchPoints: 10,
      cookieEnabled: true,
      deviceMemory: 32,
      doNotTrack: null,
      onLine: true,
      plugins: [],
      mimeTypes: [],
      storage: { estimate: async () => ({ quota: 10737418240, usage: 0 }) },
      connection: { effectiveType: '4g', rtt: 50, downlink: 10, saveData: false },
      userAgentData: {
        brands: [
          { brand: 'Not-A.Brand', version: '99' },
          { brand: 'Google Chrome', version: '157' },
          { brand: 'Chromium', version: '157' },
        ],
        mobile: false,
        platform: 'Windows',
        getHighEntropyValues: async () => ({ platform: 'Windows', platformVersion: '15.0.0', architecture: 'x86', bitness: '64', model: '', uaFullVersion: '157.0.0.0' }),
      },
    },
    // Fingerprint values captured from this machine's real Chrome; the VM reports
    // them verbatim, so matching them makes the offline token indistinguishable.
    screen: { width: 2048, height: 1152, availWidth: 2048, availHeight: 1104, availLeft: 0, availTop: 0, colorDepth: 24, pixelDepth: 24, orientation: { type: 'landscape-primary', angle: 0 } },
    innerWidth: 1267,
    innerHeight: 751,
    outerWidth: 1280,
    outerHeight: 900,
    devicePixelRatio: 1.25,
    location: {
      href: 'https://chatgpt.com/', origin: 'https://chatgpt.com', protocol: 'https:', host: 'chatgpt.com', search: '', hash: '',
      toString() { return this.href; },
    },
    localStorage: makeStorage({
      'oai/apps/noAuthUserMessageCount': '2',
      'oai/apps/lightweight-web/composerDraft/owner.v2': '{"v":2}',
      'oai/apps/lightweight-web/composerDraft/v1': '{"v":1}',
    }),
    sessionStorage: makeStorage({}),
    crypto: { getRandomValues: (a) => { for (let i = 0; i < a.length; i++) a[i] = Math.floor(Math.random() * 256); return a; }, randomUUID: () => crypto.randomUUID() },
    performance: { now: () => Date.now() },
    atob,
    btoa,
    setTimeout,
    clearTimeout,
    document: {
      // op 11 reads s.src, so these must be element-like objects, not bare strings.
      scripts: (opts.scripts || [
        'https://chatgpt.com/unauth-mweb/assets/octane-home-client-BzTHboQX.js',
        'https://chatgpt.com/sentinel/20260810913b/sdk.js',
      ]).map((s) => (typeof s === 'string' ? { src: s, dataset: {} } : s)),
      cookie: '',
      title: 'ChatGPT',
      referrer: '',
      readyState: 'complete',
      baseURI: 'https://chatgpt.com/',
      URL: 'https://chatgpt.com/',
      documentElement: { dataset: {}, style: {} },
      head: { appendChild: () => {}, querySelector: () => null },
      body: { style: {}, appendChild: () => {}, querySelector: () => null, childElementCount: 0 },
      createElement: () => makeElement(),
      querySelector: () => null,
      querySelectorAll: () => [],
      getElementsByTagName: () => [],
      location: {
        href: 'https://chatgpt.com/', origin: 'https://chatgpt.com', protocol: 'https:', host: 'chatgpt.com', pathname: '/', search: '', hash: '',
        toString() { return this.href; },
      },
    },
    // state.loaderData.root must be an EMPTY object, otherwise the decoy exception field
    // reads 'clientBootstrap' instead of 'cfIpLongitude'.
    __reactRouterContext: { future: { v7_partialHydration: true }, state: { loaderData: { root: {} }, errors: null }, manifest: {} },
    history: {
      length: 2,
      state: null,
      scrollRestoration: 'auto',
      pushState: () => {},
      replaceState: () => {},
      back: () => {},
      forward: () => {},
      go: () => {},
    },
    isSecureContext: true,
    crossOriginIsolated: false,
    // The program probes Reflect/Object on values that may be undefined in a
    // non-browser host; degrade to a no-op instead of throwing.
    Reflect: new Proxy(Reflect, {
      get(t, k) {
        if (k === 'set') {
          return (obj, key, val) => {
            if (obj === null || (typeof obj !== 'object' && typeof obj !== 'function')) return false;
            return Reflect.set(obj, key, val);
          };
        }
        if (k === 'get') {
          return (obj, key) => {
            if (obj === null || (typeof obj !== 'object' && typeof obj !== 'function')) return undefined;
            return Reflect.get(obj, key);
          };
        }
        return t[k];
      },
    }),
  };
  const misses = [];
  // A value that answers every property/method access with itself, so fingerprint
  // probes never throw on a host that lacks the real API.
  const universal = UNIVERSAL;

  const permissive = (obj, label) => new Proxy(obj, {
    get(t, k) {
      if (k in t) return t[k];
      if (misses.length < 200) misses.push(label + '.' + String(k));
      return universal;
    },
  });
  for (const key of ['navigator', 'screen', 'document', 'performance', 'history', 'localStorage', 'sessionStorage', 'crypto']) {
    if (own[key] && typeof own[key] === 'object') own[key] = permissive(own[key], key);
  }

  const proxy = new Proxy(own, {
    get(target, key) {
      if (key in target) return target[key];
      if (key in globalThis) return globalThis[key];
      if (typeof key === 'string' && misses.length < 200) misses.push(key);
      return typeof key === 'string' ? UNIVERSAL : undefined;
    },
    getOwnPropertyDescriptor(target, key) {
      if (key in target) return Reflect.getOwnPropertyDescriptor(target, key);
      return undefined;
    },
    ownKeys(target) { return Reflect.ownKeys(target); },
    has(target, key) { return key in target || key in globalThis; },
    set(target, key, value) { target[key] = value; return true; },
  });
  proxy.__misses = misses;
  return proxy;
}

function xor(str, key) {
  let out = '';
  for (let i = 0; i < str.length; i++) {
    out += String.fromCharCode(str.charCodeAt(i) ^ key.charCodeAt(i % key.length));
  }
  return out;
}

export function runEnforcementVm(dx, key, opts = {}) {
  const a = new Map();
  let steps = 0;
  let chain = Promise.resolve();
  const timeoutMs = opts.timeoutMs || 500;

  const schedule = (fn) => {
    const p = chain.then(fn, fn);
    chain = p.then(() => {}, () => {});
    return p;
  };

  async function runProgram() {
    while (a.get(9).length > 0) {
      const [op, ...args] = a.get(9).shift();
      const fn = a.get(op);
      if (opts.trace) {
        opts.trace({ step: steps, op, args, fnType: typeof fn });
      }
      const r = fn(...args);
      if (r && typeof r.then === 'function') await r;
      steps++;
    }
  }

  function reset() {
    a.clear();
    a.set(0, runInner);
    a.set(1, (x, y) => a.set(x, xor('' + a.get(x), '' + a.get(y))));
    a.set(2, (x, v) => a.set(x, v));
    a.set(5, (x, y) => {
      const cur = a.get(x);
      if (Array.isArray(cur)) cur.push(a.get(y));
      else a.set(x, cur + a.get(y));
    });
    a.set(27, (x, y) => {
      const cur = a.get(x);
      if (Array.isArray(cur)) cur.splice(cur.indexOf(a.get(y)), 1);
      else a.set(x, cur - a.get(y));
    });
    a.set(29, (x, y, z) => a.set(x, a.get(y) < a.get(z)));
    a.set(33, (x, y, z) => a.set(x, Number(a.get(y)) * Number(a.get(z))));
    a.set(35, (x, y, z) => {
      const d = Number(a.get(z));
      a.set(x, d === 0 ? 0 : Number(a.get(y)) / d);
    });
    a.set(6, (x, y, z) => a.set(x, a.get(y)[a.get(z)]));
    // op 7: the FIRST argument is the function register (original: (e,...t)=>a.get(e)(...t.map(lookup)))
    a.set(7, (fnReg, ...argRegs) => a.get(fnReg)(...argRegs.map((k) => a.get(k))));
    a.set(17, (x, fnReg, ...argRegs) => {
      try {
        const r = a.get(fnReg)(...argRegs.map((k) => a.get(k)));
        if (r && typeof r.then === 'function') {
          return r.then((v) => { a.set(x, v); }).catch((e) => { a.set(x, '' + e); });
        }
        a.set(x, r);
      } catch (e) { a.set(x, '' + e); }
    });
    a.set(13, (x, fnReg, ...argRegs) => {
      try { a.get(fnReg)(...argRegs); } catch (e) { a.set(x, '' + e); }
    });
    a.set(8, (x, y) => a.set(x, a.get(y)));
    a.set(10, opts.window || makeWindowShim(opts));
    a.set(11, (x, reReg) => {
      // Original: o(s) = s.src ? s.src
      //                 : s.dataset.clientEntrySrc ? new URL(ce, document.baseURI).href
      //                 : ''            -- textContent is NOT used.
      const win = a.get(10);
      const doc = (win && win.document) || (typeof document !== 'undefined' ? document : null);
      const base = doc && doc.baseURI;
      let list;
      if (opts.scripts) {
        list = opts.scripts.map((s) => String(s));
      } else {
        const scripts = (doc && doc.scripts) || [];
        list = Array.prototype.map.call(scripts, (s) => {
          if (s && s.src) return String(s.src);
          const ce = s && s.dataset && s.dataset.clientEntrySrc;
          if (!ce) return '';
          try { return new URL(String(ce), base).href; } catch (e) { return String(ce); }
        });
      }
      const re = a.get(reReg);
      const first = list.map((s) => s.match(re)).filter((m) => m && m.length)[0];
      a.set(x, (first == null ? [] : first)[0] ?? null);
    });
    a.set(12, (x) => a.set(x, a));
    a.set(14, (x, y) => a.set(x, JSON.parse('' + a.get(y))));
    a.set(15, (x, y) => a.set(x, JSON.stringify(a.get(y))));
    a.set(18, (x) => a.set(x, atob('' + a.get(x))));
    a.set(19, (x) => a.set(x, btoa('' + a.get(x))));
    a.set(20, (x, y, fnReg, ...argRegs) => (a.get(x) === a.get(y) ? a.get(fnReg)(...argRegs) : null));
    a.set(21, (x, y, z, fnReg, ...argRegs) =>
      Math.abs(a.get(x) - a.get(y)) > a.get(z) ? a.get(fnReg)(...argRegs) : null);
    a.set(23, (x, fnReg, ...argRegs) => (a.get(x) === undefined ? null : a.get(fnReg)(...argRegs)));
    // Original throws on a missing member. We keep a tolerant fallback because the
    // offline shim cannot reproduce every DOM object the program probes; the values
    // it does return now match a real Chrome (see makeWindowShim).
    a.set(24, (x, y, z) => {
      const obj = a.get(y);
      const key = a.get(z);
      const fn = obj == null ? undefined : obj[key];
      if (typeof fn === 'function') a.set(x, fn.bind(obj));
      else a.set(x, UNIVERSAL);
    });
    a.set(34, (x, y) => {
      try {
        const r = a.get(y);
        return Promise.resolve(r).then((v) => { a.set(x, v); });
      } catch (e) { return undefined; }
    });
    a.set(22, (x, prog) => {
      const saved = [...a.get(9)];
      a.set(9, [...prog]);
      return runProgram()
        .catch((e) => { a.set(x, '' + e); })
        .finally(() => { a.set(9, saved); });
    });
    a.set(28, () => {});
    a.set(26, () => {});
    a.set(25, () => {});
  }

  function runInner(program) {
    return schedule(() => new Promise((resolve, reject) => {
      let settled = false;
      const timer = setTimeout(() => { settled = true; resolve('' + steps); }, timeoutMs);
      // no unref: the guard must keep the loop alive like the browser's timer does
      a.set(3, (v) => {
        if (opts.onResolve) { try { opts.onResolve(a, v); } catch (e) {} }
        if (!settled) { settled = true; clearTimeout(timer); resolve(btoa('' + v)); }
      });
      a.set(4, (v) => { if (!settled) { settled = true; clearTimeout(timer); reject(btoa('' + v)); } });
      a.set(30, (nameReg, retReg, argRegs, flags) => {
        const hasArgs = Array.isArray(flags);
        const localRegs = hasArgs ? argRegs : [];
        const body = (hasArgs ? flags : argRegs) || [];
        a.set(nameReg, (...args) => {
          if (settled) return undefined;
          const saved = [...a.get(9)];
          if (hasArgs) {
            for (let i = 0; i < localRegs.length; i++) a.set(localRegs[i], args[i]);
          }
          a.set(9, [...body]);
          return runProgram()
            .then(() => a.get(retReg))
            .catch((e) => '' + e)
            .finally(() => { a.set(9, saved); });
        });
      });
      try {
        // The program can re-enter through op 0 with a NESTED payload; use the
        // argument, not the outer dx.
        a.set(9, JSON.parse(xor(atob(program), '' + a.get(16))));
        runProgram().catch((e) => { if (!settled) { settled = true; clearTimeout(timer); resolve(btoa(steps + ': ' + e)); } });
      } catch (e) {
        if (!settled) { settled = true; clearTimeout(timer); resolve(btoa(steps + ': ' + e)); }
      }
    }));
  }

  reset();
  steps = 0;
  a.set(16, key);
  if (opts.debug) {
    const origSet = a.set.bind(a);
    a.set = function (k, v) {
      if (k === 3) opts.debug('set3:' + typeof v + ':' + String(v).slice(0, 30));
      if (k === 4) opts.debug('set4:' + typeof v);
      return origSet(k, v);
    };
  }
  return runInner(dx);
}

export { xor, atob, btoa };
