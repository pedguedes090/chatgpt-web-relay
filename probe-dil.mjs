
import fs from 'node:fs';
import { renderDil } from './lib/dil-render.mjs';
const lines = fs.readFileSync('.dil-samples.jsonl', 'utf8').split('\n').filter(Boolean);
const evs = lines.map((l) => JSON.parse(l)).filter((e) => e.dil && e.dil.constants);
// render every revision; the final one should be the complete answer
for (const [i, ev] of evs.entries()) {
  const out = renderDil(ev.dil.code, ev.dil.constants);
  if (i === evs.length - 1 || i === 0) {
    console.log('--- revision ' + ev.revision + ' (' + out.length + ' chars) ---');
    console.log(out.slice(0, 700));
  }
}
