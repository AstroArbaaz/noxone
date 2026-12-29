// The demo: a small app protected by the NoxOne SDK. Everything is in memory.
import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import express from 'express';
import { createNoxOne, memoryStore } from '../src/index.js';

const PORT = Number(process.env.PORT ?? 3000);
const ORIGIN = `http://localhost:${PORT}`;
const mode = process.env.MODE === 'shadow' ? 'shadow' : 'enforce';
const here = path.dirname(fileURLToPath(import.meta.url));
const scrypt = promisify(crypto.scrypt);
const dummySalt = crypto.randomBytes(16);

const users = new Map();
const attempts = new Map();
const store = memoryStore();
const nox = createNoxOne({
  origin: ORIGIN, name: 'NoxOne demo', store, mode,
  engine: process.env.ENGINE_URL ? { url: process.env.ENGINE_URL, key: process.env.ENGINE_KEY } : undefined,
  debug: true, // DEMO ONLY: shows scores and reasons in the browser
});
nox.onActivity((e) => {
  if (e.type !== 'alert') return;
  users.get(e.userId)?.alerts.unshift(e);
  console.log(`[alert] ${e.userId ?? 'signed out'}: ${e.text}`);
});

const app = express();
app.disable('x-powered-by');
app.use(express.static(path.join(here, 'public')));
app.use(nox.routes());
app.use('/api', nox.protect());

// ---------- login ----------
const hashPassword = (pw, salt) => scrypt(pw, salt, 64);
const cleanName = (n) => String(n ?? '').trim().toLowerCase().slice(0, 64);

app.post('/api/signup', async (req, res) => {
  const name = cleanName(req.body?.name), password = String(req.body?.password ?? '');
  if (!name || password.length < 8 || password.length > 200) return res.status(400).json({ code: 'invalid', why: 'Enter a username and a password of at least 8 characters.' });
  if (users.has(name)) return res.status(409).json({ code: 'taken', why: 'That username is taken.' });
  const user = { name, salt: crypto.randomBytes(16), alerts: [], balance: 1000, email: `${name}@example.com` };
  users.set(name, user);
  user.hash = await hashPassword(password, user.salt);
  await nox.login(req, res, { id: name, name }, { trusted: true });
  res.json({ ok: true });
});

app.post('/api/login', async (req, res) => {
  const name = cleanName(req.body?.name);
  const key = `${name}|${req.socket.remoteAddress}`;
  const recent = (attempts.get(key) ?? []).filter((t) => Date.now() - t < 60_000);
  if (recent.length >= 5) return res.status(429).json({ code: 'slow_down', why: 'Too many attempts. Wait a minute and try again.' });
  attempts.set(key, [...recent, Date.now()]);
  const user = users.get(name);
  const hash = await hashPassword(String(req.body?.password ?? '').slice(0, 200), user?.salt ?? dummySalt);
  if (!user?.hash || !crypto.timingSafeEqual(hash, user.hash)) return res.status(401).json({ code: 'wrong', why: 'Wrong username or password.' });
  attempts.delete(key);
  await nox.login(req, res, { id: name, name });
  res.json({ ok: true });
});

app.post('/api/logout', (req, res) => { nox.logout(req); res.json({ ok: true }); });

// ---------- the example app being protected ----------
const me = (req) => users.get(req.nox.user.id);
const account = async (u) => ({
  name: u.name, balance: u.balance, email: u.email,
  hasPasskey: (await store.getPasskeys(u.name)).length > 0,
  alerts: u.alerts.slice(0, 3).map(({ at, text }) => ({ at, text })),
});

app.get('/api/account', nox.guard('read'), async (req, res) => res.json(await account(me(req))));

app.post('/api/transfer', nox.guard('sensitive'), async (req, res) => {
  const amount = Number(req.body?.amount);
  const u = me(req);
  if (!Number.isInteger(amount) || amount < 1 || amount > u.balance) return res.status(400).json({ code: 'invalid', why: 'Enter a whole amount within your balance.' });
  u.balance -= amount;
  res.json(await account(u));
});

app.post('/api/email', nox.guard('sensitive', { always: true }), async (req, res) => {
  const email = String(req.body?.email ?? '').trim();
  if (!/^\S+@\S+\.\S+$/.test(email) || email.length > 200) return res.status(400).json({ code: 'invalid', why: 'Enter a valid email address.' });
  me(req).email = email;
  res.json(await account(me(req)));
});

app.listen(PORT, '127.0.0.1', () => console.log(`Open ${ORIGIN}  (mode: ${mode})`));
