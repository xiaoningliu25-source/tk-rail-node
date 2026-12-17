#!/usr/bin/env node
// screen-ur.mjs — URnetwork residential exit screening for relay-entry lines.
// Runs inside the Altare sandbox (direct access to URnetwork dynamic proxy ports).
//
// usage: node screen-ur.mjs [hk] [jp] [us] [--finalize]
//   env: PASS_TARGET=3 MAX_TEST_HK=45 MAX_TEST_JP=28 MAX_TEST_US=55
//        SKIP_ENUM=1 (reuse candidates-{cc}.json)   FINAL_WAIT_MS=600000
//
// files in /root/ur:
//   creds.json              {"hk":"urn_...","jp":"urn_...","us":"urn_..."}
//   candidates-{cc}.json    enumerated providers (cached)
//   results-{cc}.jsonl      one line per tested candidate
//   final.json              winner + pcr fields (KEEP SECRET, mode 600)
//   final-public.json       winner summary without auth tokens
import fs from 'node:fs';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import crypto from 'node:crypto';

const pexec = promisify(execFile);
const BASE = 'https://api.bringyour.com';
const DIR = process.env.UR_DIR || '/root/ur';
const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36';
const META = {
  hk: { cc: 'HK', query: 'Hong Kong', uuid: process.env.UUID_HK || crypto.randomUUID() },
  jp: { cc: 'JP', query: 'Japan', uuid: process.env.UUID_JP || crypto.randomUUID() },
  us: { cc: 'US', query: 'United States', uuid: process.env.UUID_US || crypto.randomUUID() },
};
// NOTE: "google" must not be here — Google Fiber (AS16591) is a consumer ISP and ip-api already
// reports hosting=true for GCP anyway. Only veto when ip-api said hosting=false but the org is clearly cloud/colo.
const DC_KEYWORDS = ['amazon', 'microsoft', 'azure', 'digitalocean', 'ovh', 'hetzner', 'vultr',
  'linode', 'akamai', 'cloudflare', 'oracle', 'alibaba', 'tencent', 'contabo', 'leaseweb', 'choopa',
  'm247', 'datacamp', 'packethub', 'cogent', 'gocodeit', '3xk', 'hostpapa', 'atlas networks', 'zenlayer',
  'quadranet', 'hostwinds', 'colocation'];

const args = process.argv.slice(2).filter(a => !a.startsWith('--'));
const flags = new Set(process.argv.slice(2).filter(a => a.startsWith('--')));
const countries = args.length ? args : ['hk', 'jp', 'us'];
const FINALIZE = flags.has('--finalize');
const PASS_TARGET = Number(process.env.PASS_TARGET || 999);
const MAX_TEST = {
  hk: Number(process.env.MAX_TEST_HK || 30),
  jp: Number(process.env.MAX_TEST_JP || 28),
  us: Number(process.env.MAX_TEST_US || 400),
};
const FINAL_WAIT_MS = Number(process.env.FINAL_WAIT_MS || 600000);

fs.mkdirSync(DIR, { recursive: true, mode: 0o700 });
const creds = JSON.parse(fs.readFileSync(`${DIR}/creds.json`, 'utf8'));
const CKEY = cc => creds[`${cc}2`] ? `${cc}2` : cc;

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
  } catch (e) {
    return { error: { message: String(e) } };
  }
}

async function curl(argsArr, timeoutSec) {
  try {
    const { stdout } = await pexec('curl', argsArr, { timeout: (timeoutSec + 5) * 1000, maxBuffer: 8 * 1024 * 1024 });
    return stdout;
  } catch (e) {
    return null;
  }
}

function proxyArgs(pcr, timeoutSec) {
  return ['-s', '-m', String(timeoutSec), '--proxy', `http://${pcr.proxy_host}:${pcr.http_proxy_port}`,
    '--proxy-user', `${pcr.auth_token}:`];
}

async function egressIp(pcr, timeoutSec = 14) {
  const out = await curl([...proxyArgs(pcr, timeoutSec), 'https://api.ipify.org?format=json'], timeoutSec);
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

const lastCreate = {};

async function createProxy(key, pid, cc) {
  const wait = 13500 - (Date.now() - (lastCreate[cc] || 0));
  if (wait > 0) await sleep(wait);
  for (let attempt = 0; attempt < 2; attempt++) {
    lastCreate[cc] = Date.now();
    const body = { proxy_config: { initial_device_state: { location: { connect_location_id: { client_id: pid } } } } };
    const r = await api(key, '/network/auth-client', body);
    if (!r.error && r.client_id && r.proxy_config_result) return r;
    if (attempt === 0) {
      await sleep(1500);
      await cleanup(key);
      await sleep(2500);
    } else {
      return r;
    }
  }
}

function isDC(isp, org) {
  const s = ((isp || '') + ' ' + (org || '')).toLowerCase();
  return DC_KEYWORDS.some(k => s.includes(k));
}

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
  // proxy analysis block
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
    const t0 = Date.now();
    const r = await curl(['-s', '-m', '20', '-o', '/dev/null', '-w', '%{http_code} %{time_total}', ...proxyArgs(pcr, 20),
      'https://www.gstatic.com/generate_204'], 22);
    if (r) {
      const [code, tt] = r.trim().split(' ');
      out.push({ code: Number(code), ms: Math.round(Number(tt) * 1000), wall: Date.now() - t0 });
    } else out.push({ code: 0, ms: null });
  }
  return out;
}

async function speedTest(pcr) {
  const r = await curl(['-s', '-m', '90', '-o', '/dev/null', '-w', '%{http_code} %{speed_download} %{size_download} %{time_total}',
    ...proxyArgs(pcr, 90), 'https://speed.cloudflare.com/__down?bytes=25000000'], 95);
  if (!r) return null;
  const [code, spd, size, tt] = r.trim().split(' ');
  return {
    http: Number(code),
    mbps: Math.round(Number(spd) * 8 / 1e4) / 100,
    bytes: Number(size),
    secs: Math.round(Number(tt) * 100) / 100,
  };
}

function appendResult(cc, rec) {
  fs.appendFileSync(`${DIR}/results-${cc}.jsonl`, JSON.stringify(rec) + '\n');
  try {
    const prev = loadResults(cc);
    const pass = prev.filter(r => r.verdict === 'pass');
    const cnt = {};
    for (const r of prev) cnt[r.verdict] = (cnt[r.verdict] || 0) + 1;
    fs.writeFileSync(`${DIR}/progress.txt`,
      `${nowISO()} tested=${prev.length} pass=${pass.length} ` +
      Object.entries(cnt).map(([k, v]) => `${k}:${v}`).join(' ') + '\n' +
      pass.slice(-8).reverse().map(p => `PASS ${p.ip} ${p.ipapi && p.ipapi.isp} ${p.ipapi && p.ipapi.city} scam=${p.scamalytics && p.scamalytics.fraud_score} ippure=${p.ippure && p.ippure.fraudScore} mbps=${p.speed && p.speed.mbps}`).join('\n') + '\n',
      { mode: 0o600 });
  } catch {}
}

function loadResults(cc) {
  const p = `${DIR}/results-${cc}.jsonl`;
  if (!fs.existsSync(p)) return [];
  return fs.readFileSync(p, 'utf8').split('\n').filter(Boolean).map(l => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean);
}

async function enumerate(key, query) {
  const r = await api(key, '/network/find-provider-locations', { query });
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
      const rr = await api(key, '/network/find-providers2', body);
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
  if (country) {
    await harvest(country.location_id, 'country', true);
    await harvest(country.location_id, 'country', false);
  }
  for (const c of [...cities.slice(0, 10), ...regions.slice(0, 6)]) {
    if ((c.provider_count || 0) < 2) continue;
    await harvest(c.location_id, c.name, true);
    await harvest(c.location_id, c.name, false);
  }
  const list = Object.values(out).map(p => ({
    client_id: p.client_id,
    tier: p.tier ?? 99,
    est: p.estimated_bytes_per_second || 0,
    family: p.ip_family || '',
    city: (p.location && (p.location.city || p.location.region)) || '',
    region: (p.location && p.location.region) || '',
    country: (p.location && p.location.country) || '',
  })).sort((a, b) => a.tier - b.tier || b.est - a.est);
  return list;
}

async function getCandidates(cc, key) {
  // IDS_FILE: plain text, one client_id per line, in screening order
  if (process.env.IDS_FILE && fs.existsSync(process.env.IDS_FILE)) {
    const ids = fs.readFileSync(process.env.IDS_FILE, 'utf8').split('\n').map(s => s.trim()).filter(Boolean);
    log(`[${cc.toUpperCase()}] IDS_FILE ${ids.length} ids`);
    return ids.map(id => ({ client_id: id, tier: 3, est: 0, family: 'v4-only', city: '', region: '', country: 'United States' }));
  }
  const p = `${DIR}/candidates-${cc}.json`;
  if (process.env.SKIP_ENUM && fs.existsSync(p)) {
    return JSON.parse(fs.readFileSync(p, 'utf8'));
  }
  if (fs.existsSync(p)) {
    const c = JSON.parse(fs.readFileSync(p, 'utf8'));
    if (Array.isArray(c) && c.length) return c;
  }
  log(`[${cc.toUpperCase()}] enumerating candidates...`);
  const list = await enumerate(key, META[cc].query);
  fs.writeFileSync(p, JSON.stringify(list), { mode: 0o600 });
  log(`[${cc.toUpperCase()}] enumerated ${list.length} candidates`);
  return list;
}

// ---------- screening loop ----------
async function screenCountry(cc) {
  const key = creds[CKEY(cc)];
  const ccUp = META[cc].cc;
  const cands = await getCandidates(cc, key);
  const prev = loadResults(cc);
  const testedIds = new Set(prev.map(r => r.id));
  let passers = prev.filter(r => r.verdict === 'pass');
  let testedCount = prev.length;
  log(`[${ccUp}] pool=${cands.length} already_tested=${testedCount} passers=${passers.length}`);

  for (const c of cands) {
    if (testedCount >= MAX_TEST[cc]) { log(`[${ccUp}] MAX_TEST reached`); break; }
    if (passers.length >= PASS_TARGET) { log(`[${ccUp}] PASS_TARGET reached`); break; }
    if (testedIds.has(c.client_id)) continue;

    const rec = { ts: nowISO(), id: c.client_id, city: c.city, region: c.region, tier: c.tier, est: c.est, family: c.family };
    testedCount++;
    testedIds.add(c.client_id);

    // make sure no active proxy is holding the single free slot
    await cleanup(key);
    await sleep(800);

    const r = await createProxy(key, c.client_id, cc);
    if (r.error || !r.client_id || !r.proxy_config_result) {
      rec.verdict = 'create_failed';
      rec.error = (r.error && r.error.message) || r.raw || `http ${r._http || ''}`;
      appendResult(cc, rec);
      log(`[${ccUp} ${testedCount}/${MAX_TEST[cc]}] create_failed ${String(rec.error).slice(0, 90)}`);
      continue;
    }
    const clientId = r.client_id;
    const pcr = r.proxy_config_result;
    rec.proxy_host = pcr.proxy_host;
    rec.https_proxy_port = pcr.https_proxy_port;

    try {
      // egress read #1 (allow a retry for warm-up)
      let ip = await egressIp(pcr, 14);
      if (!ip) ip = await egressIp(pcr, 10);
      if (!ip) {
        rec.verdict = 'no_egress';
        log(`[${ccUp} ${testedCount}/${MAX_TEST[cc]}] no_egress ${c.city}`);
      } else {
        rec.ip = ip;
        rec.reads = [ip];
        const ia = await ipApi(ip);
        rec.ipapi = { cc: ia.countryCode, city: ia.city, isp: ia.isp, org: ia.org, as: ia.as, proxy: ia.proxy, hosting: ia.hosting, mobile: ia.mobile };
        if (!ia.countryCode || ia.countryCode.toUpperCase() !== ccUp) {
          rec.verdict = 'country_mismatch';
        } else if (ia.hosting === true || ia.proxy === true || ia.mobile === true) {
          rec.verdict = 'ipapi_dirty';
          rec.reason = `hosting=${ia.hosting} proxy=${ia.proxy} mobile=${ia.mobile}`;
        } else if (isDC(ia.isp, ia.org)) {
          rec.verdict = 'datacenter_isp';
          rec.reason = (ia.isp || '') + '/' + (ia.org || '');
        } else {
          // 3/3 stability on the same exit IP
          let stable = true;
          for (let i = 0; i < 2; i++) {
            await sleep(1500);
            const ip2 = await egressIp(pcr, 14);
            rec.reads.push(ip2);
            if (ip2 !== ip) { stable = false; break; }
          }
          if (!stable) {
            rec.verdict = 'unstable_ip';
          } else {
            const i2 = await ip2loc(ip);
            rec.ip2loc = { is_proxy: i2.is_proxy, country_code: i2.country_code, as: i2.as, city: i2.city_name };
            if (i2.is_proxy !== false || (i2.country_code || '').toUpperCase() !== ccUp) {
              rec.verdict = 'ip2loc_dirty';
              rec.reason = `is_proxy=${i2.is_proxy} cc=${i2.country_code}`;
            } else {
              const sc = await scamalytics(ip);
              rec.scamalytics = sc;
              if (!sc.ok) { rec.verdict = 'scam_unknown'; }
              else if (sc.fraud_score === undefined || sc.fraud_score > 10 || sc.datacenter === 'Yes' || sc.server === 'Yes') {
                rec.verdict = 'scam_dirty';
                rec.reason = `score=${sc.fraud_score} dc=${sc.datacenter} server=${sc.server}`;
              } else {
                const ipd = await ippure(pcr);
                rec.ippure = ipd ? { ip: ipd.ip, fraudScore: ipd.fraudScore, isResidential: ipd.isResidential, isBroadcast: ipd.isBroadcast, asOrganization: ipd.asOrganization } : null;
                if (!ipd) { rec.verdict = 'ippure_unknown'; }
                else if (ipd.ip !== ip) { rec.verdict = 'ippure_ip_mismatch'; rec.reason = `ippure sees ${ipd.ip}`; }
                else if (ipd.fraudScore > 10) { rec.verdict = 'ippure_dirty'; rec.reason = `fraudScore=${ipd.fraudScore}`; }
                else if (ipd.isResidential === false) { rec.verdict = 'ippure_not_residential'; rec.reason = `isResidential=false asOrg=${ipd.asOrganization}`; }
                else {
                  // PASS: measure latency + 25MB speed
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
    appendResult(cc, rec);

    if (rec.verdict === 'pass') {
      passers.push(rec);
      log(`[${ccUp} ${testedCount}/${MAX_TEST[cc]}] PASS ip=${rec.ip} isp=${rec.ipapi.isp} city=${rec.ipapi.city} scam=${rec.scamalytics.fraud_score} ippure=${rec.ippure.fraudScore} mbps=${rec.speed ? rec.speed.mbps : '?'} lat=${rec.latency ? rec.latency.map(x => x.ms).join('/') : '?'}`);
    } else {
      log(`[${ccUp} ${testedCount}/${MAX_TEST[cc]}] ${rec.verdict} ip=${rec.ip || '-'} city=${c.city}${rec.reason ? ' ' + rec.reason : ''}`);
    }
  }
  log(`[${ccUp}] screening done: tested=${testedCount} passers=${passers.length}`);
  return { cc, passers };
}

// ---------- finalize: pick winner, rebind, stability 3 + 3 after wait, keep active ----------
function pickWinner(passers) {
  if (!passers.length) return null;
  const sp = p => (p.speed && p.speed.mbps) || 0;
  const f = p => (p.ippure && typeof p.ippure.fraudScore === 'number') ? p.ippure.fraudScore : 99;
  const sorted = [...passers].sort((a, b) => sp(b) - sp(a));
  let best = sorted[0];
  for (const p of sorted.slice(1)) {
    if (sp(best) > 0 && sp(p) >= sp(best) * 0.8 && f(p) < f(best)) best = p;
  }
  return best;
}

async function finalizeCountry(cc, passers) {
  const key = creds[CKEY(cc)];
  const ccUp = META[cc].cc;
  const w = pickWinner(passers);
  if (!w) { log(`[${ccUp}] FINALIZE no passers`); return null; }
  log(`[${ccUp}] finalize candidate id=${w.id} ip=${w.ip} mbps=${w.speed ? w.speed.mbps : '?'}`);

  await cleanup(key);
  await sleep(1000);
  const r = await createProxy(key, w.id, cc);
  if (r.error || !r.client_id || !r.proxy_config_result) {
    log(`[${ccUp}] FINALIZE create_failed ${JSON.stringify(r.error || r).slice(0, 120)}`);
    return null;
  }
  const pcr = r.proxy_config_result;
  const clientId = r.client_id;
  const ip = await egressIp(pcr, 20);
  if (ip !== w.ip) {
    log(`[${ccUp}] FINALIZE ip mismatch got=${ip} want=${w.ip} — removing`);
    await api(key, '/network/remove-client', { client_id: clientId });
    return null;
  }
  // 3/3 immediate
  const reads1 = [ip];
  for (let i = 0; i < 2; i++) { await sleep(1200); reads1.push(await egressIp(pcr, 15)); }
  log(`[${ccUp}] finalize immediate reads ${JSON.stringify(reads1)}; waiting ${Math.round(FINAL_WAIT_MS / 1000)}s for second stability round...`);
  await sleep(FINAL_WAIT_MS);
  const ipB = await egressIp(pcr, 20);
  const reads2 = [ipB];
  for (let i = 0; i < 2; i++) { await sleep(1200); reads2.push(await egressIp(pcr, 15)); }
  const stable = reads1.every(x => x === w.ip) && reads2.every(x => x === w.ip);
  log(`[${ccUp}] finalize second reads ${JSON.stringify(reads2)} stable=${stable}`);
  if (!stable) {
    await api(key, '/network/remove-client', { client_id: clientId });
    log(`[${ccUp}] FINALIZE unstable — removed`);
    return null;
  }
  const lat = await latencyTest(pcr);
  const spd = await speedTest(pcr);
  log(`[${ccUp}] FINALIZE speed mbps=${spd ? spd.mbps : '?'} lat=${lat.map(x => x.ms).join('/')}`);
  const finalRec = {
    cc: ccUp,
    id: w.id,
    client_id: clientId,
    exit_ip: w.ip,
    city: w.ipapi.city,
    region: w.ipapi.regionName,
    isp: w.ipapi.isp,
    org: w.ipapi.org,
    asn: w.ipapi.as,
    scamalytics: w.scamalytics,
    ippure: w.ippure,
    ip2loc: w.ip2loc,
    reads_stability: { round1: reads1, round2: reads2 },
    latency_ms: lat.map(x => x.ms),
    speed: spd,
    speed_screen: w.speed,
    proxy_host: pcr.proxy_host,
    https_proxy_port: pcr.https_proxy_port,
    http_proxy_port: pcr.http_proxy_port,
    auth_token: pcr.auth_token,
    ur_host: `${String(pcr.auth_token).toLowerCase()}.${pcr.proxy_host}`,
    path: `/ws-${cc}`,
    uuid: META[cc].uuid,
    finalized_at: nowISO(),
  };
  fs.writeFileSync(`${DIR}/final-${cc}.json`, JSON.stringify(finalRec, null, 2), { mode: 0o600 });
  const pub = { ...finalRec };
  delete pub.auth_token; delete pub.ur_host; delete pub.client_id;
  fs.writeFileSync(`${DIR}/final-public-${cc}.json`, JSON.stringify(pub, null, 2));
  log(`[${ccUp}] FINAL: uuid=${finalRec.uuid} path=${finalRec.path} ur_port=${finalRec.https_proxy_port} ip=${finalRec.exit_ip} isp=${finalRec.isp} city=${finalRec.city} mbps=${spd ? spd.mbps : '?'}`);
  return finalRec;
}

async function main() {
  if (FINALIZE) {
    const out = {};
    for (const cc of countries) {
      const results = loadResults(cc);
      const passers = results.filter(r => r.verdict === 'pass');
      out[cc] = await finalizeCountry(cc, passers);
    }
    return;
  }
  const res = await Promise.all(countries.map(cc => screenCountry(cc).catch(e => {
    log(`[${cc}] fatal ${String(e).slice(0, 200)}`);
    return { cc, passers: [] };
  })));
  for (const r of res) {
    log(`=== ${r.cc.toUpperCase()} passers=${r.passers.length}`);
    for (const p of r.passers) log(`  ${p.id} ip=${p.ip} isp=${p.ipapi.isp} city=${p.ipapi.city} scam=${p.scamalytics.fraud_score} ippure=${p.ippure.fraudScore} mbps=${p.speed ? p.speed.mbps : '?'} lat=${p.latency.map(x => x.ms).join('/')}`);
  }
}

main().catch(e => { console.error('FATAL', e); process.exit(1); });
