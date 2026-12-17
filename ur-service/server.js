// notes-service — small screening helper.
// Runs HTTP checks through residential proxy endpoints provided by an external API,
// records verdicts, and keeps the chosen endpoint bound at the end.
import http from 'node:http';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

const pexec = promisify(execFile);
const BASE = 'https://api.bringyour.com';
const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36';
const META = { hk: 'HK', jp: 'JP', us: 'US', sg: 'SG', tw: 'TW', kr: 'KR' };
const DC_KEYWORDS = ['amazon', 'microsoft', 'azure', 'digitalocean', 'ovh', 'hetzner', 'vultr', 'linode',
  'akamai', 'cloudflare', 'oracle', 'alibaba', 'tencent', 'contabo', 'leaseweb', 'choopa', 'm247', 'datacamp',
  'packethub', 'cogent', 'gocodeit', '3xk', 'hostpapa', 'atlas networks', 'zenlayer', 'quadranet', 'hostwinds', 'colocation'];
const HUB = new Set(['Ashburn', 'Santa Clara', 'San Jose', 'Fremont', 'Alviso', 'Los Angeles', 'Chicago', 'New York',
  'Cedar Knolls', 'Buffalo', 'Seattle', 'Dallas', 'Phoenix', 'Virginia']);

const sleep = ms => new Promise(r => setTimeout(r, ms));
const nowISO = () => new Date().toISOString();
const ts = () => new Date().toISOString().slice(11, 19);

const JOBS = new Map(); // acc -> state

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
    const { stdout } = await pexec('curl', a, { timeout: (timeoutSec + 6) * 1000, maxBuffer: 8 * 1024 * 1024 });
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

async function activeClients(key) {
  const r = await api(key, '/network/proxies', undefined, 'GET');
  return r.clients || r.proxies || [];
}
async function cleanup(key) {
  const cs = await activeClients(key);
  let n = 0;
  for (const c of cs) {
    const cid = c.client_id || (c.proxy_client && c.proxy_client.client_id);
    if (cid) { await api(key, '/network/remove-client', { client_id: cid }); n++; }
  }
  return n;
}

function makeCreator(key) {
  let last = 0;
  return async function createProxy(pid) {
    const wait = 13500 - (Date.now() - last);
    if (wait > 0) await sleep(wait);
    for (let attempt = 0; attempt < 2; attempt++) {
      last = Date.now();
      const body = { proxy_config: { initial_device_state: { location: { connect_location_id: { client_id: pid } } } } };
      const r = await api(key, '/network/auth-client', body);
      if (!r.error && r.client_id && r.proxy_config_result) return r;
      if (attempt === 0) { await sleep(1500); await cleanup(key); await sleep(2500); } else return r;
    }
  };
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

async function enumerate(key, cc) {
  const r = await api(key, '/network/find-provider-locations', { query: META[cc] === 'HK' ? 'Hong Kong' : META[cc] === 'JP' ? 'Japan' : 'United States' });
  const locs = r.locations || [];
  const country = locs.find(l => l.location_type === 'country');
  const regions = locs.filter(l => l.location_type === 'region').sort((a, b) => (b.provider_count || 0) - (a.provider_count || 0));
  const cities = locs.filter(l => l.location_type === 'city').sort((a, b) => (b.provider_count || 0) - (a.provider_count || 0));
  const out = {};
  async function harvest(lid, force) {
    const seen = new Set();
    for (let i = 0; i < 6; i++) {
      const body = { specs: [{ location_id: lid }], count: 20, rank_mode: 'quality' };
      if (force) body.force_minimum = true;
      if (seen.size) body.exclude_client_ids = [...seen];
      const rr = await api(key, '/network/find-providers2', body);
      const ps = rr.providers || [];
      let added = 0;
      for (const p of ps) {
        if (!p.client_id) continue;
        seen.add(p.client_id);
        if (!out[p.client_id]) { out[p.client_id] = p; added++; }
      }
      if (!ps.length || !added) break;
      await sleep(200);
    }
  }
  if (country) { await harvest(country.location_id, true); await harvest(country.location_id, false); }
  for (const c of [...cities.slice(0, 10), ...regions.slice(0, 6)]) {
    if ((c.provider_count || 0) < 2) continue;
    await harvest(c.location_id, true);
    await harvest(c.location_id, false);
  }
  return Object.values(out).map(p => ({
    client_id: p.client_id, tier: p.tier ?? 99, est: p.estimated_bytes_per_second || 0,
    city: (p.location && (p.location.city || p.location.region)) || '',
    region: (p.location && p.location.region) || '',
  }));
}

const cityOf = x => String(x.city || '').split(' (')[0];
function orderFor(cc, list, priority) {
  const pri = (priority || []).map(s => String(s).trim()).filter(Boolean);
  const byId = new Map(list.map(x => [x.client_id, x]));
  const head = pri.map(id => byId.get(id) || { client_id: id, tier: 3, est: 0, city: '(priority)' });
  const rest = list.filter(x => !pri.includes(x.client_id));
  let tail;
  if (cc === 'us') {
    const t3 = rest.filter(x => x.tier === 3);
    const good = t3.filter(x => !HUB.has(cityOf(x))).sort((a, b) => b.est - a.est);
    const bad = t3.filter(x => HUB.has(cityOf(x))).sort((a, b) => b.est - a.est);
    const t1 = rest.filter(x => x.tier === 1).sort((a, b) => b.est - a.est);
    tail = [...good, ...bad, ...t1, ...rest.filter(x => x.tier !== 3 && x.tier !== 1)];
  } else {
    tail = [...rest].sort((a, b) => b.est - a.est);
  }
  return [...head, ...tail];
}

function progressText(st) {
  const cnt = {};
  for (const r of st.results) cnt[r.verdict] = (cnt[r.verdict] || 0) + 1;
  const pass = st.results.filter(r => r.verdict === 'pass');
  return [
    `${nowISO()} acc=${st.acc} cc=${st.cc} tested=${st.results.length} pass=${pass.length} ` +
    Object.entries(cnt).map(([k, v]) => `${k}:${v}`).join(' '),
    ...pass.slice(-12).reverse().map(p => `PASS ${p.ip} ${p.ipapi && p.ipapi.isp} ${p.ipapi && p.ipapi.city} scam=${p.scamalytics && p.scamalytics.fraud_score} ippure=${p.ippure && p.ippure.fraudScore} mbps=${p.speed && p.speed.mbps}`),
    ...st.log.slice(-14),
  ].join('\n');
}

async function screenJob(st) {
  const key = st.key;
  const createProxy = makeCreator(key);
  const ccUp = META[st.cc];
  if (!st.ids || !st.ids.length) {
    st.log.push(`${ts()} enumerating ${st.cc}`);
    st.ids = await enumerate(key, st.cc);
    st.log.push(`${ts()} enumerated ${st.ids.length}`);
  }
  st.ids = orderFor(st.cc, st.ids, st.priority);
  st.log.push(`${ts()} order: total=${st.ids.length} priority=${(st.priority || []).length}`);
  st.running = true;
  for (const c of st.ids) {
    if (st.stop) break;
    if (st.results.length >= st.max) { st.log.push(`${ts()} max reached`); break; }
    if (st.results.filter(r => r.verdict === 'pass').length >= st.target) { st.log.push(`${ts()} target reached`); break; }
    if (st.results.some(r => r.id === c.client_id)) continue;

    const rec = { ts: nowISO(), acc: st.acc, id: c.client_id, city: c.city, tier: c.tier, est: c.est };
    await cleanup(key);
    await sleep(800);
    const r = await createProxy(c.client_id);
    if (r.error || !r.client_id || !r.proxy_config_result) {
      rec.verdict = 'create_failed';
      rec.error = (r.error && r.error.message) || r.raw || `http ${r._http || ''}`;
      st.results.push(rec);
      st.log.push(`${ts()} ${st.results.length}/${st.max} create_failed ${String(rec.error).slice(0, 70)}`);
      continue;
    }
    const clientId = r.client_id;
    const pcr = r.proxy_config_result;
    rec.proxy_host = pcr.proxy_host;
    rec.https_proxy_port = pcr.https_proxy_port;
    try {
      let ip = await egressIp(pcr, 14);
      if (!ip) ip = await egressIp(pcr, 10);
      if (!ip) rec.verdict = 'no_egress';
      else {
        rec.ip = ip; rec.reads = [ip];
        const ia = await ipApi(ip);
        rec.ipapi = { cc: ia.countryCode, city: ia.city, region: ia.regionName, isp: ia.isp, org: ia.org, as: ia.as, proxy: ia.proxy, hosting: ia.hosting, mobile: ia.mobile };
        if (!ia.countryCode || ia.countryCode.toUpperCase() !== ccUp) rec.verdict = 'country_mismatch';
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
            if (i2.is_proxy !== false || (i2.country_code || '').toUpperCase() !== ccUp) {
              rec.verdict = 'ip2loc_dirty'; rec.reason = `is_proxy=${i2.is_proxy} cc=${i2.country_code}`;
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
    await api(key, '/network/remove-client', { client_id: clientId });
    st.results.push(rec);
    if (rec.verdict === 'pass') {
      st.log.push(`${ts()} PASS ${rec.ip} ${rec.ipapi.isp} ${rec.ipapi.city} scam=${rec.scamalytics.fraud_score} ippure=${rec.ippure.fraudScore} mbps=${rec.speed ? rec.speed.mbps : '?'}`);
    } else {
      st.log.push(`${ts()} ${st.results.length}/${st.max} ${rec.verdict} ${rec.ip || '-'} ${c.city}${rec.reason ? ' ' + rec.reason : ''}`);
    }
    if (st.log.length > 4000) st.log.splice(0, st.log.length - 4000);
  }
  st.done = true;
  st.running = false;
  st.log.push(`${ts()} screening finished tested=${st.results.length}`);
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

async function finalizeJob(st) {
  const key = st.key;
  const ccUp = META[st.cc];
  const passers = st.results.filter(r => r.verdict === 'pass');
  const w = st.finalId ? (passers.find(p => p.id === st.finalId) || { id: st.finalId, ip: st.finalIp }) : pickWinner(passers);
  if (!w) { st.final = { error: 'no passers' }; st.running = false; return; }
  st.log.push(`${ts()} finalize id=${w.id} ip=${w.ip}`);
  const createProxy = makeCreator(key);
  await cleanup(key);
  await sleep(1000);
  const r = await createProxy(w.id);
  if (r.error || !r.client_id || !r.proxy_config_result) {
    st.final = { error: 'create_failed', detail: JSON.stringify(r.error || r).slice(0, 200) };
    st.running = false;
    return;
  }
  const pcr = r.proxy_config_result;
  const clientId = r.client_id;
  const ip = await egressIp(pcr, 20);
  if (w.ip && ip !== w.ip) {
    await api(key, '/network/remove-client', { client_id: clientId });
    st.final = { error: 'ip_mismatch', got: ip, want: w.ip };
    st.running = false;
    return;
  }
  const reads1 = [ip];
  for (let i = 0; i < 2; i++) { await sleep(1200); reads1.push(await egressIp(pcr, 15)); }
  st.log.push(`${ts()} round1 ${JSON.stringify(reads1)} waiting ${st.waitSec}s`);
  await sleep(st.waitSec * 1000);
  const ipB = await egressIp(pcr, 20);
  const reads2 = [ipB];
  for (let i = 0; i < 2; i++) { await sleep(1200); reads2.push(await egressIp(pcr, 15)); }
  const want = ip;
  const stable = reads1.every(x => x === want) && reads2.every(x => x === want);
  st.log.push(`${ts()} round2 ${JSON.stringify(reads2)} stable=${stable}`);
  if (!stable) {
    await api(key, '/network/remove-client', { client_id: clientId });
    st.final = { error: 'unstable', reads1, reads2 };
    st.running = false;
    return;
  }
  const lat = await latencyTest(pcr);
  const spd = await speedTest(pcr);
  const rec = st.results.find(x => x.id === w.id) || {};
  st.final = {
    cc: ccUp, acc: st.acc, id: w.id, client_id: clientId, exit_ip: ip,
    city: rec.ipapi && rec.ipapi.city, region: rec.ipapi && rec.ipapi.region,
    isp: rec.ipapi && rec.ipapi.isp, org: rec.ipapi && rec.ipapi.org, asn: rec.ipapi && rec.ipapi.as,
    scamalytics: rec.scamalytics, ippure: rec.ippure, ip2loc: rec.ip2loc,
    reads_stability: { round1: reads1, round2: reads2 },
    latency_ms: lat.map(x => x.ms), speed: spd, speed_screen: rec.speed,
    proxy_host: pcr.proxy_host, https_proxy_port: pcr.https_proxy_port, http_proxy_port: pcr.http_proxy_port,
    auth_token: pcr.auth_token, ur_host: `${String(pcr.auth_token).toLowerCase()}.${pcr.proxy_host}`,
    finalized_at: nowISO(),
  };
  st.log.push(`${ts()} FINAL port=${rec.https_proxy_port} ip=${ip} mbps=${spd ? spd.mbps : '?'}`);
  st.running = false;
  st.done = true;
}

// ---------- HTTP ----------
function send(res, code, obj) {
  const body = typeof obj === 'string' ? obj : JSON.stringify(obj);
  res.writeHead(code, { 'content-type': typeof obj === 'string' ? 'text/plain; charset=utf-8' : 'application/json; charset=utf-8' });
  res.end(body);
}
async function readJson(req) {
  const chunks = [];
  for await (const c of req) chunks.push(c);
  const raw = Buffer.concat(chunks).toString('utf8');
  try { return JSON.parse(raw || '{}'); } catch { return {}; }
}

function publicJob(st) {
  return {
    acc: st.acc, cc: st.cc, running: !!st.running, done: !!st.done,
    tested: st.results.length, max: st.max,
    passers: st.results.filter(r => r.verdict === 'pass').map(p => ({
      id: p.id, ip: p.ip, isp: p.ipapi && p.ipapi.isp, city: p.ipapi && p.ipapi.city,
      scam: p.scamalytics && p.scamalytics.fraud_score, ippure: p.ippure && p.ippure.fraudScore,
      residential: p.ippure && p.ippure.isResidential, mbps: p.speed && p.speed.mbps,
      lat: (p.latency || []).map(x => x.ms),
    })),
    progress: progressText(st),
    final: st.final || null,
  };
}

const server = http.createServer(async (req, res) => {
  const u = new URL(req.url, 'http://x');
  try {
    if (u.pathname !== '/' && JOB_KEY) {
      const given = req.headers['x-job-key'] || u.searchParams.get('k') || '';
      if (given !== JOB_KEY) return send(res, 401, { error: 'unauthorized' });
    }
    if (req.method === 'GET' && u.pathname === '/') return send(res, 200, 'notes-service ok\n');
    if (req.method === 'GET' && u.pathname === '/env') {
      const v = await curl(['--version'], 5);
      return send(res, 200, { node: process.version, curl: (v || 'missing').split('\n')[0] });
    }
    if (req.method === 'POST' && u.pathname === '/job') {
      const b = await readJson(req);
      if (!b.acc || !b.cc || !b.key) return send(res, 400, { error: 'acc, cc, key required' });
      if (JOBS.get(b.acc) && JOBS.get(b.acc).running) return send(res, 409, { error: 'job running for this account' });
      const st = {
        acc: b.acc, cc: b.cc, key: b.key, max: Number(b.max || 40), target: Number(b.target || 3),
        priority: b.priority || [], ids: b.ids || null, results: [], log: [], final: null,
        running: false, done: false,
      };
      JOBS.set(b.acc, st);
      screenJob(st).catch(e => { st.log.push('FATAL ' + String(e).slice(0, 200)); st.running = false; });
      return send(res, 200, { ok: true, acc: st.acc, cc: st.cc });
    }
    if (req.method === 'POST' && u.pathname === '/finalize') {
      const b = await readJson(req);
      const st = JOBS.get(b.acc);
      if (!st) return send(res, 404, { error: 'unknown acc' });
      if (st.running) return send(res, 409, { error: 'busy' });
      st.running = true; st.final = null; st.waitSec = Number(b.waitSec || 480);
      if (b.id) st.finalId = b.id;
      if (b.ip) st.finalIp = b.ip;
      finalizeJob(st).catch(e => { st.log.push('FATAL ' + String(e).slice(0, 200)); st.running = false; });
      return send(res, 200, { ok: true, acc: st.acc, waitSec: st.waitSec });
    }
    if (req.method === 'POST' && u.pathname === '/stop') {
      const b = await readJson(req);
      const st = JOBS.get(b.acc);
      if (!st) return send(res, 404, { error: 'unknown acc' });
      st.stop = true;
      return send(res, 200, { ok: true });
    }
    if (req.method === 'GET' && u.pathname === '/job') {
      const acc = u.searchParams.get('acc');
      const st = JOBS.get(acc);
      if (!st) return send(res, 404, { error: 'unknown acc' });
      return send(res, 200, publicJob(st));
    }
    if (req.method === 'GET' && u.pathname === '/jobs') {
      return send(res, 200, [...JOBS.values()].map(s => ({ acc: s.acc, cc: s.cc, running: s.running, tested: s.results.length })));
    }
    return send(res, 404, { error: 'not found' });
  } catch (e) {
    return send(res, 500, { error: String(e).slice(0, 200) });
  }
});

const PORT = Number(process.env.PORT || 3000);
const JOB_KEY = process.env.JOB_KEY || '';
server.listen(PORT, '0.0.0.0', () => console.log('notes-service listening on', PORT));
