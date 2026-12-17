#!/usr/bin/env node
// screen3.mjs — URnetwork residential exit screening for the relay-entry lines (per-account run).
// Runs inside the Altare sandbox (direct access to URnetwork dynamic proxy ports).
//
// usage: node screen3.mjs <cc> [--finalize]
//   cc            hk | jp | tw | sg | us  (country to screen)
//   env:
//     ACC=<account key in creds.json>   (default: cc)
//     MAX=<max candidates to test>      (default 40)
//     TARGET=<stop after N passers>     (default 3)
//     IDS_FILE=<file>                   one candidate per line: id|city|est
//     WAIT=<seconds between finalize stability rounds>  (default 480)
//     UUID_<CC>=...                     optional uuid to record in final json
//
// files in /root/ur:
//   creds.json                 {"jp":"urn_...","hk2":"urn_...","us2":"urn_..."}
//   results-<ACC>.jsonl        one line per tested candidate
//   progress-<ACC>.txt         human readable progress snapshot
//   final-<ACC>.json           winner with ur_host/ur_port (KEEP SECRET, mode 600)
//   final-public-<ACC>.json    winner summary without tokens
import fs from 'node:fs';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

const pexec = promisify(execFile);
const BASE = 'https://api.bringyour.com';
const DIR = process.env.UR_DIR || '/root/ur';
const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36';
const META = {
  hk: { cc: 'HK', query: 'Hong Kong' },
  jp: { cc: 'JP', query: 'Japan' },
  tw: { cc: 'TW', query: 'Taiwan' },
  sg: { cc: 'SG', query: 'Singapore' },
  us: { cc: 'US', query: 'United States' },
};
const DC_KEYWORDS = ['amazon', 'microsoft', 'azure', 'digitalocean', 'ovh', 'hetzner', 'vultr',
  'linode', 'akamai', 'cloudflare', 'oracle', 'alibaba', 'tencent', 'contabo', 'leaseweb', 'choopa',
  'm247', 'datacamp', 'packethub', 'cogent', 'gocodeit', '3xk', 'hostpapa', 'atlas networks', 'zenlayer',
  'quadranet', 'hostwinds', 'colocation'];

const args = process.argv.slice(2).filter(a => !a.startsWith('--'));
const flags = new Set(process.argv.slice(2).filter(a => a.startsWith('--')));
const cc = (args[0] || 'jp').toLowerCase();
if (!META[cc]) { console.error('bad cc', cc); process.exit(2); }
const ACC = process.env.ACC || cc;
const FINALIZE = flags.has('--finalize');
const MAX_TEST = Number(process.env.MAX || 40);
const PASS_TARGET = Number(process.env.TARGET || 3);
const WAIT_MS = Number(process.env.WAIT || 480) * 1000;
const CCUP = META[cc].cc;
const R = f => `${DIR}/${f}`;
const resultsPath = R(`results-${ACC}.jsonl`);
const progressPath = R(`progress-${ACC}.txt`);

fs.mkdirSync(DIR, { recursive: true, mode: 0o700 });
const creds = JSON.parse(fs.readFileSync(R('creds.json'), 'utf8'));
const KEY = creds[ACC];
if (!KEY) { console.error('no api key for', ACC); process.exit(2); }

const sleep = ms => new Promise(r => setTimeout(r, ms));
const ts = () => new Date().toISOString().slice(11, 19);
const log = (...a) => console.log(ts(), ...a);
const nowISO = () => new Date().toISOString();

async function api(key, pth, body, method = 'POST') {
  try {
    const r = await fetch(BASE + pth, {
      method,
      headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + key },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: AbortSignal.timeout(45000),
    });
    const t = await r.text();
    let j;
    try { j = JSON.parse(t); } catch { j = { raw: t.slice(0, 200) }; }
    if (!r.ok) return { _http: r.status, ...j };
    return j;
  } catch (e) { return { error: { message: String(e) } }; }
}

async function curl(a, timeoutSec) {
  try {
    const { stdout } = await pexec('curl', a, { timeout: (timeoutSec + 5) * 1000, maxBuffer: 8 * 1024 * 1024 });
    return stdout;
  } catch { return null; }
}

const proxyArgs = (pcr, t) => ['-s', '-m', String(t), '--proxy', `http://${pcr.proxy_host}:${pcr.http_proxy_port}`,
  '--proxy-user', `${pcr.auth_token}:`];

async function egressIp(pcr, t = 14) {
  const out = await curl([...proxyArgs(pcr, t), 'https://api.ipify.org?format=json'], t);
  if (!out) return null;
  try { return JSON.parse(out).ip || null; } catch { return null; }
}

async function activeClients() {
  const r = await api(KEY, '/network/proxies', undefined, 'GET');
  return r.clients || r.proxies || [];
}
async function cleanup() {
  const cs = await activeClients();
  let n = 0;
  for (const c of cs) {
    const cid = c.client_id || (c.proxy_client && c.proxy_client.client_id);
    if (cid) { await api(KEY, '/network/remove-client', { client_id: cid }); n++; }
  }
  return n;
}

let lastCreate = 0;
async function createProxy(pid) {
  const wait = 13500 - (Date.now() - lastCreate);
  if (wait > 0) await sleep(wait);
  for (let attempt = 0; attempt < 2; attempt++) {
    lastCreate = Date.now();
    const body = { proxy_config: { initial_device_state: { location: { connect_location_id: { client_id: pid } } } } };
    const r = await api(KEY, '/network/auth-client', body);
    if (!r.error && r.client_id && r.proxy_config_result) return r;
    if (attempt === 0) { await sleep(1500); await cleanup(); await sleep(2500); } else return r;
  }
}

const isDC = (isp, org) => {
  const s = ((isp || '') + ' ' + (org || '')).toLowerCase();
  return DC_KEYWORDS.some(k => s.includes(k));
};

async function ipApi(ip) {
  try {
    const r = await fetch(`http://ip-api.com/json/${ip}?fields=status,countryCode,regionName,city,isp,org,as,proxy,hosting,mobile,query`,
      { headers: { 'User-Agent': UA }, signal: AbortSignal.timeout(15000) });
    return await r.json();
  } catch { return {}; }
}
async function ip2loc(ip) {
  try {
    const r = await fetch(`https://api.ip2location.io/?ip=${ip}`, { signal: AbortSignal.timeout(20000) });
    return await r.json();
  } catch { return {}; }
}
function parseScam(html) {
  if (!html || html.length < 1000) return { ok: false, note: 'short page' };
  const m = html.match(/class="score">\s*Fraud Score:\s*(\d+)/i) || html.match(/Fraud Score:\s*(\d+)/i);
  const out = { ok: true };
  if (m) out.fraud_score = Number(m[1]);
  const rm = html.match(/\b(Very High Risk|High Risk|Medium Risk|Low Risk)\b/);
  if (rm) out.risk = rm[1];
  const i = html.indexOf('Does the connecting device reside in a datacenter?');
  if (i >= 0) {
    const seg = html.slice(i, i + 700);
    const dm = seg.match(/class="risk[^"]*"[^>]*>([^<]+)</);
    if (dm) out.datacenter = dm[1].trim();
  }
  const p = html.indexOf('Scamalytics Proxy Analysis');
  if (p >= 0) {
    const seg = html.slice(p, p + 4000);
    const grab = label => {
      const re = new RegExp(label + '[\\s\\S]{0,300}?class="risk[^"]*"[^>]*>([^<]+)<');
      const x = seg.match(re);
      return x ? x[1].trim() : null;
    };
    out.vpn = grab('Anonymizing VPN');
    out.tor = grab('Tor Exit Node');
    out.server = grab('Server');
    out.public_proxy = grab('Public Proxy');
  }
  return out;
}
async function scamalytics(ip) {
  const html = await (async () => {
    try {
      const r = await fetch(`https://scamalytics.com/ip/${ip}`, { headers: { 'User-Agent': UA }, signal: AbortSignal.timeout(25000) });
      return await r.text();
    } catch { return null; }
  })();
  return parseScam(html);
}
async function ippure(pcr) {
  const out = await curl([...proxyArgs(pcr, 25), '-H', 'User-Agent: ' + UA, '-H', 'Accept: application/json',
    'https://my.ippure.com/v1/info'], 25);
  if (!out) return null;
  try { return JSON.parse(out); } catch { return null; }
}
async function latencyTest(pcr) {
  const out = [];
  for (let i = 0; i < 3; i++) {
    const r = await curl(['-s', '-m', '20', '-o', '/dev/null', '-w', '%{http_code} %{time_total}', ...proxyArgs(pcr, 20),
      'https://www.gstatic.com/generate_204'], 22);
    if (r) { const [c, t] = r.trim().split(' '); out.push({ code: Number(c), ms: Math.round(Number(t) * 1000) }); }
    else out.push({ code: 0, ms: null });
  }
  return out;
}
async function speedTest(pcr) {
  const r = await curl(['-s', '-m', '90', '-o', '/dev/null', '-w', '%{http_code} %{speed_download} %{size_download} %{time_total}',
    ...proxyArgs(pcr, 90), 'https://speed.cloudflare.com/__down?bytes=25000000'], 95);
  if (!r) return null;
  const [code, spd, size, tt] = r.trim().split(' ');
  return { http: Number(code), mbps: Math.round(Number(spd) * 8 / 1e4) / 100, bytes: Number(size), secs: Math.round(Number(tt) * 100) / 100 };
}

function loadResults() {
  if (!fs.existsSync(resultsPath)) return [];
  return fs.readFileSync(resultsPath, 'utf8').split('\n').filter(Boolean)
    .map(l => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean);
}
function writeProgress() {
  try {
    const prev = loadResults();
    const pass = prev.filter(r => r.verdict === 'pass');
    const cnt = {};
    for (const r of prev) cnt[r.verdict] = (cnt[r.verdict] || 0) + 1;
    fs.writeFileSync(progressPath,
      `${nowISO()} acc=${ACC} tested=${prev.length} pass=${pass.length} ` +
      Object.entries(cnt).map(([k, v]) => `${k}:${v}`).join(' ') + '\n' +
      pass.slice(-10).reverse().map(p => `PASS ${p.ip} ${p.ipapi && p.ipapi.isp} ${p.ipapi && p.ipapi.city} scam=${p.scamalytics && p.scamalytics.fraud_score} ippure=${p.ippure && p.ippure.fraudScore} mbps=${p.speed && p.speed.mbps}`).join('\n') + '\n',
      { mode: 0o600 });
  } catch { }
}

async function enumerate() {
  const r = await api(KEY, '/network/find-provider-locations', { query: META[cc].query });
  const locs = r.locations || [];
  const country = locs.find(l => l.location_type === 'country');
  const regions = locs.filter(l => l.location_type === 'region').sort((a, b) => (b.provider_count || 0) - (a.provider_count || 0));
  const cities = locs.filter(l => l.location_type === 'city').sort((a, b) => (b.provider_count || 0) - (a.provider_count || 0));
  const out = {};
  async function harvest(lid, tag, force) {
    const seen = new Set();
    for (let i = 0; i < 6; i++) {
      const body = { specs: [{ location_id: lid }], count: 20, rank_mode: 'quality' };
      if (force) body.force_minimum = true;
      if (seen.size) body.exclude_client_ids = [...seen];
      const rr = await api(KEY, '/network/find-providers2', body);
      const ps = rr.providers || [];
      let added = 0;
      for (const p of ps) {
        if (!p.client_id) continue;
        seen.add(p.client_id);
        if (!out[p.client_id]) { out[p.client_id] = { ...p, _src: tag }; added++; }
      }
      if (!ps.length || !added) break;
      await sleep(200);
    }
  }
  if (country) { await harvest(country.location_id, 'country', true); await harvest(country.location_id, 'country', false); }
  for (const c of [...cities.slice(0, 10), ...regions.slice(0, 6)]) {
    if ((c.provider_count || 0) < 2) continue;
    await harvest(c.location_id, c.name, true);
    await harvest(c.location_id, c.name, false);
  }
  return Object.values(out).map(p => ({
    client_id: p.client_id, tier: p.tier ?? 99, est: p.estimated_bytes_per_second || 0,
    family: p.ip_family || '',
    city: (p.location && (p.location.city || p.location.region)) || '',
    region: (p.location && p.location.region) || '',
  })).sort((a, b) => a.tier - b.tier || b.est - a.est);
}

const HUB = new Set(['Ashburn', 'Santa Clara', 'San Jose', 'Fremont', 'Alviso', 'Los Angeles', 'Chicago', 'New York',
  'Cedar Knolls', 'Buffalo', 'Seattle', 'Dallas', 'Phoenix', 'Virginia']);
const cityOf = x => String(x.city || '').split(' (')[0];

function order(list) {
  const pri = (process.env.IDS_PRIORITY || '').split(',').map(s => s.trim()).filter(Boolean);
  const byId = new Map(list.map(x => [x.client_id, x]));
  const head = pri.map(id => byId.get(id) || { client_id: id, tier: 3, est: 0, family: '', city: '(priority)', region: '' });
  const rest = list.filter(x => !pri.includes(x.client_id));
  let tail;
  if (cc === 'us') {
    const t3 = rest.filter(x => x.tier === 3);
    const good = t3.filter(x => !HUB.has(cityOf(x))).sort((a, b) => b.est - a.est);
    const bad = t3.filter(x => HUB.has(cityOf(x))).sort((a, b) => b.est - a.est);
    const t1 = rest.filter(x => x.tier === 1).sort((a, b) => b.est - a.est);
    const other = rest.filter(x => x.tier !== 3 && x.tier !== 1);
    tail = [...good, ...bad, ...t1, ...other];
    log(`[${CCUP}] order: priority=${head.length} nonhub_t3=${good.length} hub_t3=${bad.length} t1=${t1.length} other=${other.length}`);
  } else {
    tail = [...rest].sort((a, b) => b.est - a.est);
    log(`[${CCUP}] order: priority=${head.length} rest=${tail.length} by est desc`);
  }
  return [...head, ...tail];
}

async function getCandidates() {
  if (process.env.IDS_FILE && fs.existsSync(process.env.IDS_FILE)) {
    const lines = fs.readFileSync(process.env.IDS_FILE, 'utf8').split('\n').map(s => s.trim()).filter(Boolean);
    log(`[${CCUP}] IDS_FILE ${lines.length} candidates`);
    return lines.map(l => {
      const [id, city, est] = l.split('|');
      return { client_id: id, tier: 3, est: Number(est || 0), family: '', city: city || '', region: '' };
    });
  }
  log(`[${CCUP}] enumerating...`);
  const list = await enumerate();
  fs.writeFileSync(R(`candidates-${cc}.json`), JSON.stringify(list), { mode: 0o600 });
  log(`[${CCUP}] enumerated ${list.length}`);
  return order(list);
}

async function screenCountry() {
  const SKIP = Number(process.env.SKIP || 0);
  const all = await getCandidates();
  let cands = all;
  if (SKIP > 0) {
    const pri = (process.env.IDS_PRIORITY || '').split(',').map(s => s.trim()).filter(Boolean);
    const head = all.filter(x => pri.includes(x.client_id));
    const rest = all.slice(SKIP).filter(x => !pri.includes(x.client_id));
    cands = [...head, ...rest];
    log(`[${CCUP}] SKIP=${SKIP} priority_kept=${head.length} -> considering ${cands.length} of ${all.length}`);
  }
  const prev = loadResults();
  const testedIds = new Set(prev.map(r => r.id));
  let passers = prev.filter(r => r.verdict === 'pass');
  let testedCount = prev.length;
  log(`[${CCUP}/${ACC}] pool=${cands.length} already=${testedCount} passers=${passers.length}`);
  writeProgress();

  for (const c of cands) {
    if (testedCount >= MAX_TEST) { log(`[${CCUP}] MAX reached`); break; }
    if (passers.length >= PASS_TARGET) { log(`[${CCUP}] TARGET reached`); break; }
    if (testedIds.has(c.client_id)) continue;

    const rec = { ts: nowISO(), acc: ACC, id: c.client_id, city: c.city, tier: c.tier, est: c.est };
    testedCount++; testedIds.add(c.client_id);

    await cleanup();
    await sleep(800);

    const r = await createProxy(c.client_id);
    if (r.error || !r.client_id || !r.proxy_config_result) {
      rec.verdict = 'create_failed';
      rec.error = (r.error && r.error.message) || r.raw || `http ${r._http || ''}`;
      fs.appendFileSync(resultsPath, JSON.stringify(rec) + '\n');
      log(`[${CCUP} ${testedCount}/${MAX_TEST}] create_failed ${String(rec.error).slice(0, 80)}`);
      continue;
    }
    const clientId = r.client_id;
    const pcr = r.proxy_config_result;
    rec.proxy_host = pcr.proxy_host;
    rec.https_proxy_port = pcr.https_proxy_port;

    try {
      let ip = await egressIp(pcr, 14);
      if (!ip) ip = await egressIp(pcr, 10);
      if (!ip) {
        rec.verdict = 'no_egress';
      } else {
        rec.ip = ip; rec.reads = [ip];
        const ia = await ipApi(ip);
        rec.ipapi = { cc: ia.countryCode, city: ia.city, region: ia.regionName, isp: ia.isp, org: ia.org, as: ia.as, proxy: ia.proxy, hosting: ia.hosting, mobile: ia.mobile };
        if (!ia.countryCode || ia.countryCode.toUpperCase() !== CCUP) rec.verdict = 'country_mismatch';
        else if (ia.hosting === true || ia.proxy === true || ia.mobile === true) {
          rec.verdict = 'ipapi_dirty'; rec.reason = `hosting=${ia.hosting} proxy=${ia.proxy} mobile=${ia.mobile}`;
        } else if (isDC(ia.isp, ia.org)) {
          rec.verdict = 'datacenter_isp'; rec.reason = (ia.isp || '') + '/' + (ia.org || '');
        } else {
          let stable = true;
          for (let i = 0; i < 2; i++) {
            await sleep(1500);
            const ip2 = await egressIp(pcr, 14);
            rec.reads.push(ip2);
            if (ip2 !== ip) { stable = false; break; }
          }
          if (!stable) rec.verdict = 'unstable_ip';
          else {
            const i2 = await ip2loc(ip);
            rec.ip2loc = { is_proxy: i2.is_proxy, country_code: i2.country_code, as: i2.as, city: i2.city_name };
            if (i2.is_proxy !== false || (i2.country_code || '').toUpperCase() !== CCUP) {
              rec.verdict = 'ip2loc_dirty'; rec.reason = `is_proxy=${i2.is_proxy} cc=${i2.country_code} msg=${i2.message || ''}`;
            } else {
              const sc = await scamalytics(ip);
              rec.scamalytics = sc;
              if (!sc.ok) rec.verdict = 'scam_unknown';
              else if (sc.fraud_score === undefined || sc.fraud_score > 10 || sc.datacenter === 'Yes' || sc.server === 'Yes') {
                rec.verdict = 'scam_dirty'; rec.reason = `score=${sc.fraud_score} dc=${sc.datacenter} server=${sc.server}`;
              } else {
                const ipd = await ippure(pcr);
                rec.ippure = ipd ? { ip: ipd.ip, fraudScore: ipd.fraudScore, isResidential: ipd.isResidential, asOrganization: ipd.asOrganization } : null;
                if (!ipd) rec.verdict = 'ippure_unknown';
                else if (ipd.ip !== ip) { rec.verdict = 'ippure_ip_mismatch'; rec.reason = `sees ${ipd.ip}`; }
                else if (ipd.fraudScore > 10) { rec.verdict = 'ippure_dirty'; rec.reason = `fraudScore=${ipd.fraudScore}`; }
                else if (ipd.isResidential === false) { rec.verdict = 'ippure_not_residential'; rec.reason = `asOrg=${ipd.asOrganization}`; }
                else {
                  rec.latency = await latencyTest(pcr);
                  rec.speed = await speedTest(pcr);
                  rec.verdict = 'pass';
                }
              }
            }
          }
        }
      }
    } catch (e) {
      rec.verdict = rec.verdict || 'error';
      rec.error = String(e).slice(0, 200);
    }

    await api(KEY, '/network/remove-client', { client_id: clientId });
    fs.appendFileSync(resultsPath, JSON.stringify(rec) + '\n');
    if (rec.verdict === 'pass') {
      passers.push(rec);
      log(`[${CCUP} ${testedCount}/${MAX_TEST}] PASS ip=${rec.ip} isp=${rec.ipapi.isp} city=${rec.ipapi.city} scam=${rec.scamalytics.fraud_score} ippure=${rec.ippure.fraudScore} mbps=${rec.speed ? rec.speed.mbps : '?'} lat=${(rec.latency || []).map(x => x.ms).join('/')}`);
    } else {
      log(`[${CCUP} ${testedCount}/${MAX_TEST}] ${rec.verdict} ip=${rec.ip || '-'} city=${c.city}${rec.reason ? ' ' + rec.reason : ''}`);
    }
    writeProgress();
  }
  log(`[${CCUP}] done tested=${testedCount} passers=${passers.length}`);
}

function pickWinner(passers) {
  if (!passers.length) return null;
  const sp = p => (p.speed && p.speed.mbps) || 0;
  const f = p => (p.ippure && typeof p.ippure.fraudScore === 'number') ? p.ippure.fraudScore : 99;
  const sorted = [...passers].sort((a, b) => sp(b) - sp(a));
  let best = sorted[0];
  for (const p of sorted.slice(1)) if (sp(best) > 0 && sp(p) >= sp(best) * 0.8 && f(p) < f(best)) best = p;
  return best;
}

async function finalizeOne(w) {
  await cleanup();
  await sleep(1000);
  const r = await createProxy(w.id);
  if (r.error || !r.client_id || !r.proxy_config_result) { log(`[${CCUP}] FINALIZE create_failed ${JSON.stringify(r.error || r).slice(0, 120)}`); return null; }
  const pcr = r.proxy_config_result;
  const clientId = r.client_id;
  const ip = await egressIp(pcr, 20);
  if (ip !== w.ip) {
    log(`[${CCUP}] FINALIZE ip mismatch got=${ip} want=${w.ip} — removing`);
    await api(KEY, '/network/remove-client', { client_id: clientId });
    return null;
  }
  const reads1 = [ip];
  for (let i = 0; i < 2; i++) { await sleep(1200); reads1.push(await egressIp(pcr, 15)); }
  log(`[${CCUP}] round1 ${JSON.stringify(reads1)} waiting ${Math.round(WAIT_MS / 1000)}s`);
  await sleep(WAIT_MS);
  const ipB = await egressIp(pcr, 20);
  const reads2 = [ipB];
  for (let i = 0; i < 2; i++) { await sleep(1200); reads2.push(await egressIp(pcr, 15)); }
  const stable = reads1.every(x => x === w.ip) && reads2.every(x => x === w.ip);
  log(`[${CCUP}] round2 ${JSON.stringify(reads2)} stable=${stable}`);
  if (!stable) {
    await api(KEY, '/network/remove-client', { client_id: clientId });
    log(`[${CCUP}] FINALIZE unstable — removed`);
    return null;
  }
  const lat = await latencyTest(pcr);
  const spd = await speedTest(pcr);
  const finalRec = {
    cc: CCUP, acc: ACC, id: w.id, client_id: clientId, exit_ip: w.ip,
    city: w.ipapi.city, region: w.ipapi.regionName, isp: w.ipapi.isp, org: w.ipapi.org, asn: w.ipapi.as,
    scamalytics: w.scamalytics, ippure: w.ippure, ip2loc: w.ip2loc,
    reads_stability: { round1: reads1, round2: reads2 },
    latency_ms: lat.map(x => x.ms), speed: spd, speed_screen: w.speed,
    proxy_host: pcr.proxy_host, https_proxy_port: pcr.https_proxy_port, http_proxy_port: pcr.http_proxy_port,
    auth_token: pcr.auth_token, ur_host: `${String(pcr.auth_token).toLowerCase()}.${pcr.proxy_host}`,
    path: `/ws-${cc}`, finalized_at: nowISO(),
  };
  fs.writeFileSync(R(`final-${ACC}.json`), JSON.stringify(finalRec, null, 2), { mode: 0o600 });
  const pub = { ...finalRec };
  delete pub.auth_token; delete pub.ur_host; delete pub.client_id;
  fs.writeFileSync(R(`final-public-${ACC}.json`), JSON.stringify(pub, null, 2));
  log(`[${CCUP}] FINAL ur_port=${finalRec.https_proxy_port} ip=${finalRec.exit_ip} isp=${finalRec.isp} city=${finalRec.city} mbps=${spd ? spd.mbps : '?'}`);
  return finalRec;
}


async function finalizeCountry() {
  const passers = loadResults().filter(r => r.verdict === 'pass');
  if (!passers.length) { log(`[${CCUP}] FINALIZE no passers`); return null; }
  const sp = p => (p.speed && p.speed.mbps) || 0;
  const sorted = [...passers].sort((a, b) => sp(b) - sp(a));
  for (const w of sorted) {
    log(`[${CCUP}] finalize try id=${w.id} ip=${w.ip} mbps=${w.speed ? w.speed.mbps : '?'}`);
    const r = await finalizeOne(w);
    if (r) return r;
    log(`[${CCUP}] candidate ${w.id} failed, trying next passer`);
  }
  log(`[${CCUP}] FINALIZE all passers failed`);
  return null;
}

(FINALIZE ? finalizeCountry() : screenCountry()).catch(e => { console.error('FATAL', e); process.exit(1); });
