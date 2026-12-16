// enum-extra-us.mjs — enumerate US providers across ALL locations except the Ashburn/Virginia datacenter hub.
// Our first enumeration only harvested the top-10 cities (Ashburn etc.), so the ~130 smaller cities were never seen.
import fs from 'node:fs';
const BASE = 'https://api.bringyour.com';
const creds = JSON.parse(fs.readFileSync('/root/ur/creds.json', 'utf8'));
const key = creds.us;
const sleep = ms => new Promise(r => setTimeout(r, ms));
async function api(pth, body, method = 'POST') {
  try {
    const r = await fetch(BASE + pth, {
      method,
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + key },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(45000),
    });
    const t = await r.text();
    return JSON.parse(t);
  } catch (e) { return { error: String(e) }; }
}
const r = await api('/network/find-provider-locations', { query: 'United States' });
const locs = r.locations || [];
console.log('locations', locs.length);
const skip = /ashburn|virginia/i;
const targets = locs.filter(l => l.location_type !== 'country' && !skip.test(l.name || '') && (l.provider_count || 0) > 0);
console.log('targets', targets.length, 'providers', targets.reduce((s, l) => s + (l.provider_count || 0), 0));
const out = {};
let done = 0;
for (const loc of targets) {
  const seen = new Set();
  const maxPages = Math.min(6, Math.max(1, Math.ceil((loc.provider_count || 0) / 20) + 1));
  for (let i = 0; i < maxPages; i++) {
    const body = { specs: [{ location_id: loc.location_id }], count: 20, rank_mode: 'quality' };
    if (seen.size) body.exclude_client_ids = [...seen];
    const rr = await api('/network/find-providers2', body);
    const ps = rr.providers || [];
    let added = 0;
    for (const p of ps) {
      if (!p.client_id) continue;
      seen.add(p.client_id);
      if (!out[p.client_id]) { out[p.client_id] = { ...p, _src: loc.name, _locCount: loc.provider_count }; added++; }
    }
    if (!ps.length || !added) break;
    await sleep(100);
  }
  done++;
  if (done % 15 === 0) console.log('loc', done, '/', targets.length, loc.name, loc.provider_count, 'pool', Object.keys(out).length);
}
const arr = Object.values(out).map(p => ({
  client_id: p.client_id, tier: p.tier ?? 99, est: p.estimated_bytes_per_second || 0,
  family: p.ip_family || '',
  city: (p.location && (p.location.city || p.location.region)) || p._src || '',
  region: (p.location && p.location.region) || '',
  country: (p.location && p.location.country) || '',
  src: p._src || '', srcCount: p._locCount || 0,
}));
arr.sort((a, b) => a.tier - b.tier || b.est - a.est);
fs.writeFileSync('/root/ur/candidates-us-extra.json', JSON.stringify(arr));
const tiers = {};
for (const x of arr) tiers[x.tier] = (tiers[x.tier] || 0) + 1;
console.log('total', arr.length, 'tiers', JSON.stringify(tiers));
console.log('sample', JSON.stringify(arr.slice(0, 8).map(x => [x.tier, Math.round(x.est / 1024), x.city])));
