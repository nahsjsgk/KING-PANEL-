'use strict';
/* KING PANEL server: پنل + مدیریت Xray + لینک ساب واقعی (بدون وابستگی) */
const http = require('http'), fs = require('fs'), net = require('net'), zlib = require('zlib'), crypto = require('crypto'), path = require('path');
const { spawn, exec, execFile } = require('child_process');
const PORT = +process.env.PORT || 3000;
const DIR = process.env.DATA_DIR || (fs.existsSync('/data') ? '/data' : '/tmp/kp');
fs.mkdirSync(DIR, { recursive: true });
const DBF = path.join(DIR, 'db.json');
const HTML = process.env.PANEL_HTML ? zlib.gunzipSync(Buffer.from(process.env.PANEL_HTML, 'base64')) : fs.readFileSync(path.join(__dirname, 'index.html'));
const XBIN = process.env.XRAY_BIN || '/tmp/xr/xray';
const GB = 1073741824;
const NOTICE = 'vless://kdjshsjakkabahshlkvv@0.0.0.0:443?security=&encryption=&headerType=none&type=tcp#%D9%81%D8%B1%D9%88%D8%B4%E2%80%8C%20%DA%A9%D8%A7%D9%86%D9%81%DB%8C%D9%86%DA%AF%20%D9%87%D8%A7%DB%8C%20%D9%BE%D9%86%D9%84%20%D9%85%D9%85%D9%86%D9%88%D8%B9%F0%9F%9A%AB';
const R = { vless: { port: 10001, path: '/vl' }, vmess: { port: 10002, path: '/in2' }, trojan: { port: 10003, path: '/tr' }, vlesshu: { port: 10004, path: '/hu' } };
const ROUTE = { '/vl': 10001, '/in2': 10002, '/tr': 10003, '/hu': 10004 };

/* ---------- ذخیره‌سازی ---------- */
let db = { pw: null, sessions: [], master: crypto.randomBytes(12).toString('hex'), cfgs: [] };
try { db = { ...db, ...JSON.parse(fs.readFileSync(DBF, 'utf8')) }; } catch (e) { }
const flushDb = () => { try { fs.writeFileSync(DBF, JSON.stringify(db)); } catch (e) { } };
let wt; const save = () => { clearTimeout(wt); wt = setTimeout(flushDb, 300); };
process.on('SIGTERM', () => { flushDb(); process.exit(0); });

const active = c => c.on && (!c.exp || c.exp > Date.now()) && (!c.gb || c.used < c.gb * GB);
const host = req => String(req.headers['x-forwarded-host'] || req.headers.host || '').split(',')[0].trim();
const pf = n => 'KING | ' + String(n || '').replace(/^KING \| /i, '').slice(0, 50);

function link(c, h) {
  const r = R[c.p];
  if (c.p === 'vmess') return 'vmess://' + Buffer.from(JSON.stringify({ v: '2', ps: c.name, add: h, port: '443', id: c.id, aid: '0', scy: 'auto', net: 'ws', type: 'none', host: h, path: r.path, tls: 'tls', sni: h, alpn: 'http/1.1', fp: 'android', insecure: '0', pcs: '', vcn: '' })).toString('base64');
  const q = new URLSearchParams({ path: r.path, security: 'tls', alpn: 'http/1.1', insecure: '0', host: h, fp: 'android', type: c.p === 'vlesshu' ? 'httpupgrade' : 'ws', allowInsecure: '0', sni: h });
  if (c.p !== 'trojan') q.set('encryption', 'none');
  return (c.p === 'trojan' ? 'trojan' : 'vless') + `://${c.id}@${h}:443?${q}#${encodeURIComponent(c.name)}`;
}
const view = (c, h) => ({ id: c.id, name: c.name, p: c.p, days: c.days, exp: c.exp, gb: c.gb, dev: c.dev, on: c.on, used: Math.round(c.used / GB * 100) / 100, link: link(c, h), full: link(c, h) + '\n' + NOTICE, sub: `https://${h}/sub/${c.sid}` });
const list = h => db.cfgs.map(c => view(c, h));

/* ---------- Xray ---------- */
function xcfg() {
  const act = db.cfgs.filter(active), by = p => act.filter(c => c.p === p);
  const ib = (tag, p, proto, clients, net) => ({
    tag, listen: '127.0.0.1', port: R[p].port, protocol: proto,
    settings: proto === 'vless' ? { clients, decryption: 'none' } : { clients },
    streamSettings: net === 'ws' ? { network: 'ws', wsSettings: { path: R[p].path } } : { network: 'httpupgrade', httpupgradeSettings: { path: R[p].path } }
  });
  const uid = c => ({ id: c.id, email: 'u:' + c.id, level: 0 });
  return {
    log: { loglevel: 'warning' }, stats: {}, api: { tag: 'api', services: ['StatsService'] },
    policy: { levels: { 0: { statsUserUplink: true, statsUserDownlink: true } } },
    inbounds: [
      { tag: 'api', listen: '127.0.0.1', port: 10085, protocol: 'dokodemo-door', settings: { address: '127.0.0.1' } },
      ib('vl', 'vless', 'vless', by('vless').map(uid), 'ws'),
      ib('vm', 'vmess', 'vmess', by('vmess').map(uid), 'ws'),
      ib('tr', 'trojan', 'trojan', by('trojan').map(c => ({ password: c.id, email: 'u:' + c.id, level: 0 })), 'ws'),
      ib('hu', 'vlesshu', 'vless', by('vlesshu').map(uid), 'httpupgrade')
    ],
    outbounds: [{ protocol: 'freedom', tag: 'direct' }],
    routing: { rules: [{ type: 'field', inboundTag: ['api'], outboundTag: 'api' }] }
  };
}
let xp = null, xsig = '', xerr = 'در حال نصب Xray...', xt;
function xrun() {
  const cfg = xcfg(), sig = JSON.stringify(cfg.inbounds.map(i => i.settings));
  if (sig === xsig && xp) return;
  xsig = sig;
  fs.writeFileSync(path.join(DIR, 'xray.json'), JSON.stringify(cfg));
  const start = () => {
    xp = spawn(XBIN, ['run', '-c', path.join(DIR, 'xray.json')], { stdio: 'inherit' });
    xerr = '';
    xp.once('exit', code => { xp = null; xerr = 'Xray متوقف شد (' + code + ')؛ ری‌استارت...'; setTimeout(() => { xsig = ''; xrun(); }, 3000); });
    xp.once('error', e => { xp = null; xerr = String(e.message || e); });
  };
  if (xp) { const old = xp; xp = null; old.removeAllListeners('exit'); old.once('exit', () => setTimeout(start, 300)); old.kill(); } else start();
}
const schedule = () => { if (!fs.existsSync(XBIN)) return; clearTimeout(xt); xt = setTimeout(xrun, 800); };
function install() {
  if (fs.existsSync(XBIN)) { xerr = ''; return xrun(); }
  const a = process.arch === 'arm64' ? 'arm64-v8a' : '64', d = path.dirname(XBIN);
  fs.mkdirSync(d, { recursive: true });
  exec(`wget -q -O /tmp/xray.zip https://github.com/XTLS/Xray-core/releases/latest/download/Xray-linux-${a}.zip && unzip -qo /tmp/xray.zip -d ${d} && chmod +x ${XBIN}`, { timeout: 180000 }, err => {
    if (err) { xerr = 'نصب Xray ناموفق بود: ' + String(err.message).slice(0, 120); return setTimeout(install, 30000); }
    xerr = ''; xrun();
  });
}
setInterval(() => {
  if (!xp) return;
  execFile(XBIN, ['api', 'statsquery', '--server=127.0.0.1:10085', '-reset'], { timeout: 8000 }, (e, out) => {
    if (e) return;
    try {
      let ch = false;
      for (const s of JSON.parse(out).stat || []) {
        const m = /^user>>>u:(.+)>>>traffic>>>(uplink|downlink)$/.exec(s.name);
        const c = m && db.cfgs.find(x => x.id === m[1]);
        if (c) { c.used += +s.value || 0; ch = true; }
      }
      if (ch) { save(); schedule(); }
    } catch (x) { }
  });
}, +process.env.STATS_MS || 30000);
setInterval(schedule, +process.env.SCHED_MS || 60000);

/* ---------- احراز هویت ---------- */
const sh = t => crypto.createHash('sha256').update(t).digest('hex');
const hpw = (pw, salt) => crypto.scryptSync(pw, salt, 32).toString('hex');
const mkSess = () => { const t = crypto.randomBytes(24).toString('hex'); db.sessions.push(sh(t)); if (db.sessions.length > 20) db.sessions.shift(); save(); return t; };
const authed = req => { const m = /(?:^|; )kp=([a-f0-9]+)/.exec(req.headers.cookie || ''); return !!m && db.sessions.includes(sh(m[1])); };
const ck = (req, t) => `kp=${t}; Path=/; HttpOnly; SameSite=Lax; Max-Age=31536000${req.headers['x-forwarded-proto'] === 'https' ? '; Secure' : ''}`;
const tries = new Map();
const limited = ip => { const t = tries.get(ip) || { n: 0, t: Date.now() }; if (Date.now() - t.t > 60000) { t.n = 0; t.t = Date.now(); } t.n++; tries.set(ip, t); return t.n > 8; };
const send = (res, code, obj, h = {}) => { res.writeHead(code, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...h }); res.end(JSON.stringify(obj)); };
const body = req => new Promise(r => { let b = ''; req.on('data', d => { b += d; if (b.length > 20000) req.destroy(); }); req.on('end', () => { try { r(JSON.parse(b || '{}')); } catch (e) { r({}); } }); });
const int = (v, lo, hi, d) => { v = Math.floor(+v); return Number.isFinite(v) ? Math.min(hi, Math.max(lo, v)) : d; };

/* ---------- سرور HTTP ---------- */
const server = http.createServer(async (req, res) => {
  try {
    const p = new URL(req.url, 'http://x').pathname, h = host(req), ip = String(req.headers['x-forwarded-for'] || req.socket.remoteAddress).split(',')[0].trim();
    if (p === '/health') return res.end('ok');
    let m;
    if ((m = /^\/sub\/(all\/)?([a-f0-9]+)$/.exec(p))) {
      let cs;
      if (m[1]) cs = m[2] === db.master ? db.cfgs : null; else { const c = db.cfgs.find(x => x.sid === m[2]); cs = c ? [c] : null; }
      if (!cs) { res.writeHead(404); return res.end('not found'); }
      const act = cs.filter(active), used = act.reduce((a, c) => a + c.used, 0), tot = act.reduce((a, c) => a + (c.gb ? c.gb * GB : 0), 0);
      const exps = act.filter(c => c.exp).map(c => c.exp);
      res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store', 'Profile-Update-Interval': '6', 'Subscription-Userinfo': `upload=0; download=${Math.round(used)}; total=${tot}${exps.length ? '; expire=' + Math.floor(Math.min(...exps) / 1000) : ''}` });
      return res.end(Buffer.from(act.map(c => link(c, h)).concat(NOTICE).join('\n')).toString('base64'));
    }
    if (p === '/' || p === '/index.html') { res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' }); return res.end(HTML); }
    if (!p.startsWith('/api/')) { res.writeHead(404); return res.end('not found'); }
    const A = authed(req);
    if (p === '/api/state') return send(res, 200, { setup: !!db.pw, authed: A, xray: xerr || 'ok', master: A ? `https://${h}/sub/all/${db.master}` : '' });
    if (p === '/api/setup' && req.method === 'POST') {
      const b = await body(req);
      if (db.pw) return send(res, 409, { error: 'رمز قبلاً تعیین شده' });
      if (String(b.pw || '').length < 6) return send(res, 400, { error: 'رمز باید حداقل ۶ کاراکتر باشد' });
      const salt = crypto.randomBytes(8).toString('hex'); db.pw = { salt, hash: hpw(b.pw, salt) };
      return send(res, 200, { ok: 1 }, { 'Set-Cookie': ck(req, mkSess()) });
    }
    if (p === '/api/login' && req.method === 'POST') {
      if (limited(ip)) return send(res, 429, { error: 'تلاش زیاد؛ یک دقیقه صبر کنید' });
      const b = await body(req);
      if (!db.pw || !crypto.timingSafeEqual(Buffer.from(hpw(String(b.pw || ''), db.pw.salt)), Buffer.from(db.pw.hash))) return send(res, 401, { error: 'رمز اشتباه است' });
      return send(res, 200, { ok: 1 }, { 'Set-Cookie': ck(req, mkSess()) });
    }
    if (!A) return send(res, 401, { error: 'auth' });
    const out = () => { save(); schedule(); send(res, 200, { cfgs: list(h) }); };
    if (p === '/api/configs' && req.method === 'GET') return send(res, 200, { cfgs: list(h) });
    if (p === '/api/configs' && req.method === 'POST') {
      const b = await body(req), days = int(b.days, 0, 3650, 30);
      if (!R[b.p]) return send(res, 400, { error: 'پروتکل نامعتبر' });
      db.cfgs.unshift({ id: crypto.randomUUID(), sid: crypto.randomBytes(8).toString('hex'), name: pf(b.name || crypto.randomBytes(3).toString('hex')), p: b.p, days, exp: days ? Date.now() + days * 864e5 : 0, gb: int(b.gb, 0, 100000, 0), dev: int(b.dev, 0, 100, 1), on: true, used: 0, t: Date.now() });
      return out();
    }
    if (p === '/api/configs' && req.method === 'DELETE') { db.cfgs = []; return out(); }
    if (p === '/api/password' && req.method === 'POST') {
      const b = await body(req);
      if (!crypto.timingSafeEqual(Buffer.from(hpw(String(b.old || ''), db.pw.salt)), Buffer.from(db.pw.hash))) return send(res, 401, { error: 'رمز فعلی اشتباه است' });
      if (String(b.new || '').length < 6) return send(res, 400, { error: 'رمز جدید کوتاه است' });
      const salt = crypto.randomBytes(8).toString('hex'); db.pw = { salt, hash: hpw(b.new, salt) }; db.sessions = []; save();
      return send(res, 200, { ok: 1 }, { 'Set-Cookie': ck(req, mkSess()) });
    }
    if ((m = /^\/api\/configs\/([0-9a-f-]+)(\/renew)?$/.exec(p))) {
      const c = db.cfgs.find(x => x.id === m[1]);
      if (!c) return send(res, 404, { error: 'پیدا نشد' });
      if (req.method === 'DELETE') { db.cfgs = db.cfgs.filter(x => x !== c); return out(); }
      if (m[2] && req.method === 'POST') {
        const d = c.days || 30, n = Date.now();
        if (c.exp) { if (c.exp < n) { c.exp = n + d * 864e5; c.days = d; } else { c.exp += d * 864e5; c.days += d; } }
        c.used = 0; return out();
      }
      if (req.method === 'PUT') {
        const b = await body(req);
        if (b.name !== undefined && String(b.name).trim()) c.name = pf(b.name);
        if (R[b.p]) c.p = b.p;
        if (b.days !== undefined) { c.days = int(b.days, 0, 3650, c.days); c.exp = c.days ? Date.now() + c.days * 864e5 : 0; }
        if (b.gb !== undefined) c.gb = int(b.gb, 0, 100000, c.gb);
        if (b.dev !== undefined) c.dev = int(b.dev, 0, 100, c.dev);
        if (b.on !== undefined) c.on = !!b.on;
        if (b.newUuid) c.id = crypto.randomUUID();
        if (b.resetUsage) c.used = 0;
        return out();
      }
    }
    send(res, 404, { error: 'not found' });
  } catch (e) { try { send(res, 500, { error: 'خطای سرور' }); } catch (x) { } }
});

/* پروکسی WebSocket/HTTPUpgrade به Xray (بر اساس مسیر) */
server.on('upgrade', (req, sock, head) => {
  const port = ROUTE[req.url.split('?')[0]];
  if (!port) return sock.destroy();
  const up = net.connect(port, '127.0.0.1', () => {
    let h = `${req.method} ${req.url} HTTP/1.1\r\n`;
    for (let i = 0; i < req.rawHeaders.length; i += 2) h += `${req.rawHeaders[i]}: ${req.rawHeaders[i + 1]}\r\n`;
    up.write(h + '\r\n'); if (head && head.length) up.write(head);
    sock.pipe(up); up.pipe(sock);
  });
  up.on('error', () => sock.destroy()); sock.on('error', () => up.destroy());
  sock.on('close', () => up.destroy()); up.on('close', () => sock.destroy());
});
server.listen(PORT, '0.0.0.0', () => { console.log('KING PANEL on', PORT, 'data:', DIR); install(); });
