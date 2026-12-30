const express = require('express'), crypto = require('crypto'), { Pool } = require('pg');
const E = process.env;
for (const k of ['DATABASE_URL','SECRET','ADMIN_PASSWORD']) if (!E[k]) throw new Error('Missing ' + k);
const db = new Pool({ connectionString: E.DATABASE_URL });
const q = async (sql, p) => (await db.query(sql, p)).rows;
const app = express();
const hmac = (key, s) => crypto.createHmac('sha256', key).update(s).digest('hex');
const same = (a, b) => { const x = Buffer.from(String(a)), y = Buffer.from(String(b)); return x.length === y.length && crypto.timingSafeEqual(x, y); };
const h = fn => (req, res) => fn(req, res).catch(e => {
  const known = typeof e.code === 'number' && e.code >= 400 && e.code < 600;
  if (!known) console.error(e);
  res.status(known ? e.code : 500).json({ error: known ? e.message : 'Server error' });
});
const fail = (code, msg) => { throw Object.assign(new Error(msg), { code }); };
const hits = new Map();
const limit = (key, max) => { const now = Date.now(), a = (hits.get(key) || []).filter(t => now - t < 3600000); if (a.length >= max) fail(429, 'Thodi var pachi try karo'); hits.set(key, [...a, now]); };

async function activate(orderId) {
  const [p] = await q("UPDATE payments SET status='paid' WHERE order_id=$1 AND status='created' RETURNING *", [orderId]);
  if (p) await q("UPDATE users SET plan=$1, expires=now()+interval '30 days' WHERE id=$2", [p.plan, p.user_id]);
}

app.post('/api/webhook', express.raw({ type: '*/*' }), h(async (req, res) => {
  if (!E.RAZORPAY_WEBHOOK_SECRET || !same(hmac(E.RAZORPAY_WEBHOOK_SECRET, req.body), req.headers['x-razorpay-signature'])) fail(400, 'Bad signature');
  const ev = JSON.parse(req.body);
  if (ev.event === 'order.paid') await activate(ev.payload.order.entity.id);
  res.json({ ok: true });
}));
app.use(express.json({ limit: '6mb' }));
app.set('trust proxy', 1);
app.get('/', (req, res) => res.sendFile(__dirname + '/index.html'));

const token = id => { const d = `${id}.${Date.now() + 7 * 864e5}`; return `${d}.${hmac(E.SECRET, d)}`; };
const hashPw = (pw, salt) => crypto.scryptSync(pw, salt, 32).toString('hex');

app.post('/api/auth', h(async (req, res) => {
  const email = String(req.body.email || '').trim().toLowerCase(), pw = String(req.body.password || '');
  if (!/^\S+@\S+\.\S+$/.test(email) || pw.length < 8 || pw.length > 100) fail(400, 'Sachu email ane 8+ akshar no password nakho');
  limit('auth' + req.ip, 20);
  let [u] = await q('SELECT * FROM users WHERE email=$1', [email]);
  if (req.body.signup) {
    if (u) fail(400, 'Aa email par account chhe');
    limit('signup' + req.ip, 3);
    const salt = crypto.randomBytes(16).toString('hex');
    [u] = await q('INSERT INTO users(email,pass) VALUES($1,$2) RETURNING *', [email, `${salt}:${hashPw(pw, salt)}`]);
  } else {
    const [salt, hash] = u ? u.pass.split(':') : ['x', ''];
    if (!same(hashPw(pw, salt), hash)) fail(401, 'Email ke password khoto chhe');
  }
  res.json({ token: token(u.id) });
}));

async function me(req) {
  const [id, exp, sig] = String(req.headers.authorization || '').split('.');
  if (!sig || !same(hmac(E.SECRET, `${id}.${exp}`), sig) || exp < Date.now()) fail(401, 'Login karo');
  const [u] = await q('SELECT * FROM users WHERE id=$1', [id]);
  if (!u) fail(401, 'Login karo');
  const paid = u.expires && u.expires > new Date();
  const [plan] = await q('SELECT * FROM plans WHERE id=$1', [paid ? u.plan : 'free']);
  const period = paid ? 'p' + u.expires.getTime() : new Date(Date.now() + 19800000).toISOString().slice(0, 10);
  return { u, plan, paid, period };
}

app.get('/api/me', h(async (req, res) => {
  const { u, plan, paid, period } = await me(req);
  const used = Object.fromEntries((await q('SELECT kind,n FROM usage WHERE user_id=$1 AND period=$2', [u.id, period])).map(r => [r.kind, r.n]));
  res.json({ email: u.email, plan, expires: paid ? u.expires : null, used, plans: await q('SELECT * FROM plans ORDER BY price') });
}));

async function gemini(text) {
  if (!E.GEMINI_API_KEY) fail(503, 'AI haju chalu nathi');
  const r = await fetch('https://generativelanguage.googleapis.com/v1beta/openai/chat/completions', { method: 'POST', headers: { Authorization: 'Bearer ' + E.GEMINI_API_KEY, 'Content-Type': 'application/json' }, body: JSON.stringify({ model: E.GEMINI_MODEL || 'gemini-3.8-flash', messages: [{ role: 'user', content: text }] }), signal: AbortSignal.timeout(120000) });
  const j = await r.json();
  if (!r.ok) { console.error(JSON.stringify(j)); fail(502, 'AI service error'); }
  return j.choices[0].message.content;
}

const use = kind => h(async (req, res) => {
  const { u, plan, period } = await me(req);
  const text = String(req.body.text || '').trim().slice(0, 2000);
  if (!text) fail(400, 'Kaik lakho');
  if (kind !== 'chat') fail(503, 'Aa feature haju chalu nathi');
  const ok = plan[kind] > 0 && (await q('INSERT INTO usage VALUES($1,$2,$3,1) ON CONFLICT(user_id,kind,period) DO UPDATE SET n=usage.n+1 WHERE usage.n<$4 RETURNING n', [u.id, kind, period, plan[kind]])).length;
  if (!ok) fail(402, 'Limit puri thai gai. Upgrade karo.');
  try {
    res.json({ text: await gemini(text) });
  } catch (e) {
    await q('UPDATE usage SET n=n-1 WHERE user_id=$1 AND kind=$2 AND period=$3', [u.id, kind, period]);
    throw e;
  }
});
for (const k of ['chat', 'edit', 'image']) app.post('/api/' + k, use(k));

async function razorpay(path, body) {
  if (!E.RAZORPAY_KEY_ID || !E.RAZORPAY_KEY_SECRET) fail(503, 'Payment haju chalu nathi');
  const r = await fetch('https://api.razorpay.com/v1/' + path, { method: body ? 'POST' : 'GET', headers: { Authorization: 'Basic ' + Buffer.from(E.RAZORPAY_KEY_ID + ':' + E.RAZORPAY_KEY_SECRET).toString('base64'), 'Content-Type': 'application/json' }, body: body && JSON.stringify(body) });
  if (!r.ok) fail(502, 'Payment error');
  return r.json();
}

app.post('/api/order', h(async (req, res) => {
  const { u, plan, paid } = await me(req);
  const [p] = await q("SELECT * FROM plans WHERE id=$1 AND id<>'free'", [req.body.plan]);
  if (!p) fail(400, 'Plan nathi');
  if (paid && p.price <= plan.price) fail(400, 'Chalu plan puro thay pachi kharido');
  const o = await razorpay('orders', { amount: p.price * 100, currency: 'INR' });
  await q('INSERT INTO payments(order_id,user_id,plan,amount) VALUES($1,$2,$3,$4)', [o.id, u.id, p.id, p.price]);
  res.json({ key: E.RAZORPAY_KEY_ID, order_id: o.id, amount: o.amount });
}));

app.post('/api/verify', h(async (req, res) => {
  const { u } = await me(req);
  const { razorpay_order_id: oid, razorpay_payment_id: pid, razorpay_signature: sig } = req.body;
  const [p] = await q('SELECT * FROM payments WHERE order_id=$1 AND user_id=$2', [oid, u.id]);
  if (!p || !E.RAZORPAY_KEY_SECRET || !same(hmac(E.RAZORPAY_KEY_SECRET, `${oid}|${pid}`), sig)) fail(400, 'Payment verify na thayu');
  if ((await razorpay('orders/' + p.order_id)).status !== 'paid') fail(400, 'Payment haju puru nathi');
  await activate(p.order_id);
  res.json({ ok: true });
}));

function admin(req) { limit('adm' + req.ip, 60); if (!same(req.headers['x-admin'] || '', E.ADMIN_PASSWORD)) fail(401, 'Admin password khoto'); }
app.get('/api/admin', h(async (req, res) => {
  admin(req);
  res.json({
    users: await q('SELECT id,email,plan,expires FROM users ORDER BY id DESC LIMIT 200'),
    payments: await q('SELECT * FROM payments ORDER BY created DESC LIMIT 200'),
    plans: await q('SELECT * FROM plans ORDER BY price')
  });
}));
app.post('/api/admin/plan', h(async (req, res) => {
  admin(req);
  const v = ['price', 'chat', 'edit', 'image'].map(k => Number(req.body[k]));
  if (!v.every(n => Number.isInteger(n) && n >= 0) || (req.body.id !== 'free' && v[0] < 1)) fail(400, 'Khota number');
  if (req.body.id === 'free') v[0] = 0;
  await q('UPDATE plans SET price=$1,chat=$2,edit=$3,image=$4 WHERE id=$5', [...v, req.body.id]);
  res.json({ ok: true });
}));

db.query(`
CREATE TABLE IF NOT EXISTS users(id serial PRIMARY KEY, email text UNIQUE, pass text, plan text DEFAULT 'free', expires timestamptz);
CREATE TABLE IF NOT EXISTS plans(id text PRIMARY KEY, price int, chat int, edit int, image int);
CREATE TABLE IF NOT EXISTS usage(user_id int, kind text, period text, n int, PRIMARY KEY(user_id,kind,period));
CREATE TABLE IF NOT EXISTS payments(order_id text PRIMARY KEY, user_id int, plan text, amount int, status text DEFAULT 'created', created timestamptz DEFAULT now());
INSERT INTO plans VALUES('free',0,20,2,1),('pro',199,500,50,50),('premium',499,2000,200,200) ON CONFLICT DO NOTHING;
`).then(() => app.listen(E.PORT || 3000, () => console.log('XYRO AI chalu')));
