// SOCKS5 CONNECT tunnel — zero dependencies. Proven against WARP's WarpProxy listener.
//   greeting must offer ONLY no-auth; CONNECT must be IPv4/ATYP=1 (domain ATYP=3 is ignored).
// A layer-4 tunnel: the inner TLS bytes (our hand-built Chrome ClientHello) pass through unchanged.
import net from 'node:net';
import dns from 'node:dns';

function resolve4(host) {
  if (net.isIPv4(String(host))) return Promise.resolve(String(host));
  return new Promise((resolve, reject) => {
    dns.resolve4(String(host), (err, addrs) => {
      if (err || !addrs || !addrs.length) reject(new Error('socks5: no A record for ' + host));
      else resolve(addrs[0]);
    });
  });
}

// opts: { host, port=443, proxyHost, proxyPort, addrPicker?(addrs)->addr }
export async function socks5Connect(opts) {
  const proxyPort = opts.proxyPort || 40000;
  const port = opts.port || 443;
  const lst = opts.addrPicker
    ? null
    : null;
  const addrs = [await resolve4(opts.host)];
  const addr = opts.addrPicker ? opts.addrPicker(addrs) : addrs[0];
  const ip = addr.split('.').map(Number);

  return new Promise((resolve, reject) => {
    const sock = net.connect({ host: opts.proxyHost || '127.0.0.1', port: proxyPort });
    sock.setNoDelay(true);
    const fail = (e) => { try { sock.destroy(); } catch (e2) {} reject(e); };
    sock.once('error', fail);

    // stage 1: greeting — one byte stream, so read the reply with a one-shot data hook
    sock.once('connect', () => sock.write(Buffer.from([0x05, 0x01, 0x00])));
    sock.once('data', function onGreet(d) {
      if (d[0] !== 0x05) return fail(new Error('socks5: bad greeting version ' + d[0]));
      if (d[1] !== 0x00) return fail(new Error('socks5: method rejected (' + d[1] + ')'));

      // stage 2: CONNECT by IPv4
      sock.write(Buffer.concat([
        Buffer.from([0x05, 0x01, 0x00, 0x01, ip[0], ip[1], ip[2], ip[3]]),
        Buffer.from([(port >> 8) & 0xff, port & 0xff]),
      ]));
      sock.once('data', function onReply(d) {
        // reply: VER REP RSV ATYP ADDR PORT — ATYP=1 shape is 10 bytes; peek the code
        if (d[1] !== 0x00) {
          const why = { 1: 'general failure', 2: 'not allowed', 3: 'network unreachable', 4: 'host unreachable', 5: 'connection refused' }[d[1]] || ('reply ' + d[1]);
          return fail(new Error('socks5 CONNECT failed: ' + why));
        }
        sock.removeListener('error', fail);
        sock.on('error', () => {});
        resolve(sock);
      });
    });
  });
}
