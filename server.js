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
const LANDING = "<!doctype html><html><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>Ma Jadid</title>\n<style>body{font-family:sans-serif;text-align:center;padding:40px 20px}a.b{display:inline-block;margin:12px;padding:14px 24px;background:#0a7c5a;color:#fff;border-radius:10px;text-decoration:none}</style></head><body>\n<h2>Ma Jadid</h2><p id=\"m\">Opening the app...</p><a class=\"b\" id=\"open\" href=\"#\">Open in Ma Jadid</a>\n<script>\n(function(){\nvar h=location.hash||\"\",kind=null,val=null,m;\nif((m=h.match(/^#u=(.+)$/))){kind=\"u\";val=m[1];}\nelse if((m=h.match(/^#g=(.+)$/))){kind=\"g\";val=m[1];}\nif(!kind){document.getElementById(\"open\").style.display=\"none\";document.getElementById(\"m\").textContent=\"Ma Jadid server\";return;}\nvar path=kind+\"/\"+val;\nvar isAndroid=/android/i.test(navigator.userAgent);\nvar url=isAndroid?\"intent://\"+path+\"#Intent;scheme=madjadid;package=com.ayoub.madjadid;end\":\"madjadid://\"+path;\ndocument.getElementById(\"open\").href=url;\nlocation.href=url;\n})();\n</script></body></html>";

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

const srv = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://x');
  const ip = req.headers['x-forwarded-for'] || req.socket.remoteAddress;
  if (url.pathname === '/' && (req.headers.accept || '').includes('text/html')) {
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    return res.end(LANDING);
  }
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
      res.on('close', () => { const w = waiters.get(me) || []; waiters.set(me, w.filter(r => r !== res)); }); // client gone: do not hand it messages
      setTimeout(() => {
        const w = waiters.get(me) || [];
        if (w.includes(res)) { waiters.set(me, w.filter(r => r !== res)); send(res, 200, { boot: BOOT, messages: [] }); }
      }, 25000);
      return;
    }
    send(res, 404, { error: 'not found' });
  } catch (e) { send(res, 500, { error: 'server error' }); }

});
srv.keepAliveTimeout = 65000; srv.headersTimeout = 70000;
srv.on('connection', s => s.setNoDelay(true));
srv.listen(PORT, () => console.log('Ma Jadid server on ' + PORT));

