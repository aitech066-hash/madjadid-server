// Ma Jadid relay server. No dependencies. Messages kept in memory only (lost on restart/sleep).
const http = require('http');
const crypto = require('crypto');
const PORT = process.env.PORT || 3000;
const users = new Map();    // name -> {salt, hash}
const tokens = new Map();   // token -> name
const inbox = new Map();    // name -> [{id, from, text, ts}]
const waiters = new Map();  // name -> [res]
const hits = new Map();     // ip -> {n, t}
let nextId = 1;
const BOOT = crypto.randomBytes(6).toString('hex'); // changes on every restart

function limited(ip) {
  const now = Date.now(); let h = hits.get(ip);
  if (!h || now - h.t > 60000) h = { n: 0, t: now };
  h.n++; hits.set(ip, h); return h.n > 300;
}
const send = (res, code, obj) => { res.writeHead(code, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(obj)); };
const hash = (p, salt) => crypto.scryptSync(p, salt, 32).toString('hex');
function body(req) {
  return new Promise((ok) => {
    let d = ''; req.on('data', c => { d += c; if (d.length > 7000000) req.destroy(); });
    req.on('end', () => { try { ok(JSON.parse(d || '{}')); } catch { ok({}); } });
  });
}
const validName = n => typeof n === 'string' && /^[a-zA-Z0-9_.]{3,24}$/.test(n);
const auth = req => tokens.get((req.headers.authorization || '').replace('Bearer ', ''));

function deliver(to, msg) {
  if (!inbox.has(to)) inbox.set(to, []);
  const q = inbox.get(to); q.push(msg); if (q.length > 200) q.shift();
  const ws = waiters.get(to) || []; waiters.set(to, []);
  ws.forEach(r => send(r, 200, { boot: BOOT, messages: q.filter(m => m.id > (r.since || 0)) }));
}

http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://x');
  const ip = req.headers['x-forwarded-for'] || req.socket.remoteAddress;
  if (url.pathname === '/' || url.pathname === '/health') return send(res, 200, { ok: true, name: 'madjadid-server' });
  if (limited(ip) && url.pathname !== '/poll') return send(res, 429, { error: 'too many requests' });
  try {
    if (req.method === 'POST' && (url.pathname === '/register' || url.pathname === '/login')) {
      const { u, p } = await body(req);
      if (!validName(u) || typeof p !== 'string' || p.length < 6) return send(res, 400, { error: 'bad username or password (min 6 chars)' });
      if (url.pathname === '/register') {
        if (users.has(u)) return send(res, 409, { error: 'username taken' });
        const salt = crypto.randomBytes(16).toString('hex');
        users.set(u, { salt, hash: hash(p, salt) });
      } else {
        const x = users.get(u);
        if (!x) return send(res, 404, { error: 'no such user' });
        if (!crypto.timingSafeEqual(Buffer.from(x.hash), Buffer.from(hash(p, x.salt)))) return send(res, 401, { error: 'wrong username or password' });
      }
      const t = crypto.randomBytes(24).toString('hex'); tokens.set(t, u);
      return send(res, 200, { token: t, user: u });
    }
    const me = auth(req);
    if (!me) return send(res, 401, { error: 'login required' });
    if (req.method === 'POST' && url.pathname === '/send') {
      const { to, data } = await body(req); // data = base64 blob (the app's encoded message), max ~5 MB
      if (!users.has(to)) return send(res, 404, { error: 'no such user' });
      if (typeof data !== 'string' || !data || data.length > 6500000) return send(res, 400, { error: 'bad or too big data' });
      const m = { id: nextId++, from: me, data, ts: Date.now() };
      deliver(to, m); return send(res, 200, { ok: true, id: m.id });
    }
    if (req.method === 'GET' && url.pathname === '/exists') {
      return send(res, 200, { exists: users.has(url.searchParams.get('u') || '') });
    }
    if (req.method === 'GET' && url.pathname === '/poll') {
      const since = parseInt(url.searchParams.get('since') || '0', 10);
      const old = (inbox.get(me) || []).filter(m => m.id > since && Date.now() - m.ts < 7 * 86400000);
      inbox.set(me, old); // messages the client already has are dropped
      const q = old;
      if (q.length) return send(res, 200, { boot: BOOT, messages: q });
      res.since = since;
      waiters.set(me, [...(waiters.get(me) || []), res]);
      setTimeout(() => {
        const w = waiters.get(me) || [];
        if (w.includes(res)) { waiters.set(me, w.filter(r => r !== res)); send(res, 200, { boot: BOOT, messages: [] }); }
      }, 25000);
      return;
    }
    send(res, 404, { error: 'not found' });
  } catch (e) { send(res, 500, { error: 'server error' }); }

}).listen(PORT, () => console.log('Ma Jadid server on ' + PORT));
