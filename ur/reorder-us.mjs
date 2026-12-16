// reorder-us.mjs — reorder remaining US candidates: non-datacenter-hub tier3 first (by est desc), then hub tier3, then other tiers
import fs from 'node:fs';
const p = '/root/ur/candidates-us.json';
const c = JSON.parse(fs.readFileSync(p, 'utf8'));
const tested = new Set(fs.readFileSync('/root/ur/results-us.jsonl', 'utf8').split('\n').filter(Boolean).map(l => JSON.parse(l).id));
const rest = c.filter(x => !tested.has(x.client_id));
const cy = x => String(x.city || '').split(' (')[0];
const hub = new Set(['Ashburn', 'Santa Clara', 'San Jose', 'Fremont', 'Alviso', 'Los Angeles', 'Chicago', 'New York',
  'Cedar Knolls', 'Buffalo', 'Seattle', 'Dallas', 'Phoenix', 'Virginia']);
const t3 = rest.filter(x => x.tier === 3);
const good = t3.filter(x => !hub.has(cy(x))).sort((a, b) => b.est - a.est);
const bad = t3.filter(x => hub.has(cy(x))).sort((a, b) => b.est - a.est);
const other = rest.filter(x => x.tier !== 3);
fs.writeFileSync(p, JSON.stringify([...good, ...bad, ...other]));
console.log('rest', rest.length, 'good', good.length, 'bad', bad.length, 'other', other.length);
console.log(JSON.stringify(good.slice(0, 8).map(x => [Math.round(x.est / 1024), cy(x)])));
