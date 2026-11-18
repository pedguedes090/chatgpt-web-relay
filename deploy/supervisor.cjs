#!/usr/bin/env node
// Container PID1: never exits. Exposes /debug (port 9002) with the child log tail so a
// crash-loop stays diagnosable, and respawns the relay with backoff.
const http = require('node:http');
const { spawn } = require('node:child_process');
const fs = require('node:fs');
const LOG = '/app/child.log';
let respawnCount = 0;
let currentLog = "";
function tail() { try { return fs.readFileSync(LOG, "utf8").split("\n").slice(-60).join("\n"); } catch (e) { return "(no log yet)"; } }
http.createServer((req, res) => { res.writeHead(200, { 'content-type': 'text/plain' }); res.end('SUPERVISOR ALIVE\nrespawns: ' + respawnCount + '\n--- child log tail ---\n' + tail() + '\n--- uptime pid1: ' + process.uptime() + 's\n'); }).listen(9002, '0.0.0.0');
function startChild() {
  respawnCount++;
  const child = spawn('node', ['server.mjs'], { env: { ...process.env, HOST: '0.0.0.0', INCLUDE_DIRECT: '0' }, stdio: ['ignore', 'pipe', 'pipe'] });
  child.stdout.on('data', (d) => { currentLog += d.toString(); try { fs.appendFileSync(LOG, currentLog); currentLog = ''; } catch (e) {} });
  child.stderr.on('data', (d) => { try { fs.appendFileSync(LOG, '[stderr] ' + d.toString()); } catch (e) {} });
  child.on('exit', (code, sig) => {
    try { fs.appendFileSync(LOG, 'CHILD EXITED code=' + code + ' sig=' + sig + '\n'); } catch (e) {}
    setTimeout(startChild, Math.min(10000, 2000 * Math.max(1, respawnCount)));
  });
}
// provision the tunnels too - the watcher on the server side adopts whatever comes up
const prov = spawn('node', ['deploy/provision.cjs'], { env: { ...process.env, HOST: '0.0.0.0' }, stdio: ['ignore', 'pipe', 'pipe'] });
prov.stdout.on('data', (d) => { try { fs.appendFileSync(LOG, '[prov] ' + d.toString()); } catch (e) {} });
prov.stderr.on('data', (d) => { try { fs.appendFileSync(LOG, '[prov-err] ' + d.toString()); } catch (e) {} });
prov.on('exit', (code) => { try { fs.appendFileSync(LOG, '[prov] finished code=' + code + '\n'); } catch (e) {} });

startChild();