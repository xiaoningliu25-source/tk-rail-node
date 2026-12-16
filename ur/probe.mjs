#!/usr/bin/env node
// probe.mjs — check the account's active UR proxy: list it and curl egress with verbose timing
import fs from 'node:fs';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
const pexec = promisify(execFile);
const creds = JSON.parse(fs.readFileSync(process.env.UR_DIR || '/root/ur/creds.json', 'utf8'));
const cc = process.argv[2] || 'hk';
const r = await (await fetch('https://api.bringyour.com/network/proxies', { headers: { Authorization: 'Bearer ' + creds[cc] } })).json();
const cs = r.clients || r.proxies || [];
console.log('active', cs.length);
for (const c of cs) {
  const p = c.proxy_client || c;
  console.log('host', p.proxy_host, 'http', p.http_proxy_port, 'https', p.https_proxy_port, 'authlen', (p.auth_token || '').length);
  const args = ['-sS', '-m', '25', '-w', '\\nHTTP=%{http_code} time=%{time_total}\\n',
    '--proxy', `http://${p.proxy_host}:${p.http_proxy_port}`, '--proxy-user', `${p.auth_token}:`,
    'https://api.ipify.org?format=json'];
  const t0 = Date.now();
  try {
    const out = await pexec('curl', args, { timeout: 30000 });
    console.log('wall_ms', Date.now() - t0, out.stdout.trim());
  } catch (e) {
    console.log('ERR wall_ms', Date.now() - t0, e.status, String(e.stderr || e).slice(0, 600));
  }
}
