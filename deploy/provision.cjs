#!/usr/bin/env node
// Provision tunnels with HARD bounds, then EXIT. The server boots independently and
// late-discovers tunnels via egresses-live.json.
// Datacenter reality: Cloudflare refuses wgcf register from DC IPs, so committed
// profiles (deploy/warp-profiles) are the primary source; runtime registration is fallback.
const { execFileSync, spawn } = require('node:child_process');
const fs = require('node:fs');
const net = require('node:net');
const N = Number(process.env.N_EGRESS || 3);
const DATA = process.env.DATA_DIR || (process.cwd() + '/warp-data');
fs.mkdirSync(DATA, { recursive: true });
const NL = String.fromCharCode(10);
  const PUBKEY = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=";

function portUp(port) {
  return new Promise((resolve) => {
    const s = net.connect({ host: '127.0.0.1', port });
    s.on('connect', () => { s.destroy(); resolve(true); });
    s.on('error', () => resolve(false));
    setTimeout(() => { try { s.destroy(); } catch (e) {} resolve(false); }, 700);
  });
}

async function main() {
  const up = [];
  for (let i = 1; i <= N; i++) {
    const PORT = 1080 + i;
    const eps = String(process.env.ENDPOINTS || '').split(',').map((s) => s.trim()).filter(Boolean);
    const EP = eps[i - 1] || ('162.159.192.' + i);
    try {
      if (!fs.existsSync(DATA + "/p" + i + ".conf")) {
        const pre = process.cwd() + "/deploy/warp-profiles/p" + i + ".conf";
        if (fs.existsSync(pre)) {
          fs.copyFileSync(pre, DATA + "/p" + i + ".conf");
          console.log("[egress " + i + "] using committed profile");
        } else {
          console.log("[egress " + i + "] registering WARP account (bounded 30s)...");
          execFileSync("wgcf", ["register", "--accept-tos", "--config", DATA + "/p" + i + ".yml"], { stdio: ["ignore", "inherit", "ignore"], timeout: 30000 });
          execFileSync("wgcf", ["generate", "--config", DATA + "/p" + i + ".yml", "--profile", DATA + "/p" + i + ".conf"], { stdio: ["ignore", "inherit", "ignore"], timeout: 30000 });
        }
      }
      const conf = fs.readFileSync(DATA + "/p" + i + ".conf", "utf8");
      const priv = conf.split(NL).find((l) => l.startsWith("PrivateKey"));
      const addr4 = conf.split(NL).find((l) => l.startsWith("Address = 172"));
      if (!priv || !addr4) throw new Error("profile incomplete");
      const wgc = ["[Interface]", priv, addr4, "DNS = 1.1.1.1", "MTU = 1280", "", "[Peer]", "PublicKey = " + PUBKEY, "AllowedIPs = 0.0.0.0/0", "Endpoint = " + EP + ":2408", "", "[Socks5]", "BindAddress = 127.0.0.1:" + PORT].join(NL);
      fs.writeFileSync(DATA + "/wg" + i + ".conf", wgc);
      const wp = spawn("wireproxy", ["-c", DATA + "/wg" + i + ".conf", "-s"], { stdio: "ignore", detached: process.platform !== "win32" ? false : true });
      wp.unref();
      console.log("[egress " + i + "] wireproxy started -> " + EP + ":2408 socks :" + PORT);
    } catch (e) {
      console.log("[egress " + i + "] SKIPPED: " + String(e.message).split(NL)[0]);
    }
  }
  await new Promise((r) => setTimeout(r, 9000));
  for (let i = 1; i <= N; i++) {
    if (await portUp(1080 + i)) up.push("socks5://127.0.0.1:" + (1080 + i));
    else console.log("[egress " + i + "] tunnel not reachable in time - excluded");
  }
  fs.writeFileSync(process.cwd() + "/egresses-live.json", JSON.stringify(up));
  console.log("[egress] live list: " + up.join(","));
}
main().then(() => process.exit(0)).catch((e) => { console.error("provision error:", e.message); process.exit(0); });