import assert from 'node:assert/strict';
import { once } from 'node:events';
import test from 'node:test';
import express from 'express';
import { createNoxOne } from '../src/index.js';
import { device, HUMAN } from './device.js';

const ana = { id: 7, name: 'Ana' };
const BOT = { clicks: { mouse: 3, deadCentre: 3, jumped: 3, pressMs: 1 }, typing: { keys: 20, dwellMs: 1, flightSd: 2 } };

// A tiny app using the SDK. `trusted` stands for a signup.
async function start(t, options = {}, setup = () => {}) {
  const nox = createNoxOne({ origin: 'http://localhost', ...options });
  const app = express();
  setup(app);
  app.use(nox.routes());
  app.use('/api', nox.protect());
  app.post('/api/login', async (req, res) => { await nox.login(req, res, ana, { trusted: req.body.trusted }); res.json({ ok: true }); });
  app.post('/api/trust', async (req, res) => { await nox.trust(req); res.json({ ok: true }); });
  app.get('/api/inspect', nox.guard('read'), async (req, res) => res.json(await nox.inspect(req)));
  app.post('/api/pay', nox.guard('sensitive'), (req, res) => res.json({ paid: req.body.amount, by: req.nox.user.id }));
  app.use((err, _req, res, _next) => res.status(err.status ?? 500).json({ error: err.message }));
  const server = app.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => { server.close(); server.closeAllConnections(); });
  const url = `http://127.0.0.1:${server.address().port}`;
  return { nox, url, connect: () => device(url) };
}

test('developers can see how a session looks and what it did', async (t) => {
  const { nox, connect } = await start(t);
  const live = [];
  nox.onActivity((e) => live.push(e.type));
  const d = await connect();
  await d.call('POST', '/noxone/telemetry', HUMAN);
  await d.call('POST', '/api/login', { trusted: true });
  await d.call('POST', '/api/pay', { amount: 5 });

  const [s, ...others] = await nox.sessions('7'); // ids match as text or number
  assert.equal(others.length, 0);
  assert.equal(s.looks, 'human');
  assert.equal(s.userId, 7);
  assert.equal(s.sameUser.state, 'confirmed');
  assert.equal(s.input.typing.keys, HUMAN.typing.keys);
  assert.ok(s.reasons.for.length > 0);
  assert.equal((await d.call('GET', '/api/inspect')).data.id, s.id);
  assert.ok(!JSON.stringify(s).includes(d.cookie.split('=')[1]), 'the cookie must not leak');

  const [last, first] = nox.activity(7);
  assert.deepEqual([last.type, last.method, last.path, first.type], ['allowed', 'POST', '/api/pay', 'login']);
  assert.equal(nox.activity(7, { limit: 1 }).length, 1);
  assert.deepEqual(live, ['login', 'allowed']);

  assert.equal(nox.endSession(s.id), true);
  assert.equal(nox.endSession(s.id), false);
  assert.equal((await d.call('GET', '/api/inspect')).data.code, 'session_ended');
  assert.deepEqual(await nox.sessions(7), []);
  assert.equal(nox.activity(7)[0].type, 'ended'); // history outlives the session
});

test('a scripted session looks automated', async (t) => {
  const { nox, connect } = await start(t);
  const d = await connect();
  await d.call('POST', '/api/login', { trusted: true });
  await d.call('POST', '/noxone/telemetry', BOT);
  assert.equal((await nox.sessions(7))[0].looks, 'automated');
  assert.equal((await d.call('GET', '/api/inspect')).data.code, 'paused');
});

test('the browser gets no scores or reasons unless debug is on', async (t) => {
  for (const debug of [false, true]) {
    const { connect } = await start(t, { debug });
    const d = await connect();
    await d.call('POST', '/api/login', { trusted: true });
    const report = (await d.call('POST', '/noxone/telemetry', BOT)).data;
    const { why } = (await d.call('POST', '/api/pay', { amount: 5 })).data;
    if (debug) { assert.ok(report.human.score); assert.match(why, /automated/); } else { assert.deepEqual(report, { ok: true }); assert.doesNotMatch(why, /automated/); }
  }
});

test('a new device is in doubt until the app trusts it', async (t) => {
  const { nox, connect } = await start(t);
  const d = await connect();
  await d.call('POST', '/noxone/telemetry', HUMAN);
  await d.call('POST', '/api/login', {});
  assert.equal((await nox.sessions(7))[0].sameUser.state, 'doubt');
  assert.equal((await d.call('POST', '/noxone/passkey/add/options', {})).status, 403);
  assert.equal((await d.call('POST', '/api/pay', { amount: 5 })).data.code, 'step_up');
  await d.call('POST', '/api/trust', {});
  assert.equal((await d.call('POST', '/noxone/passkey/add/options', {})).status, 200);
  assert.deepEqual((await d.call('POST', '/api/pay', { amount: 5 })).data, { paid: 5, by: 7 });
});

test('shadow mode records what it would have stopped', async (t) => {
  const { nox, connect } = await start(t, { mode: 'shadow' });
  const d = await connect();
  await d.call('POST', '/api/login', {});
  assert.equal((await d.call('POST', '/api/pay', { amount: 5 })).status, 200);
  assert.equal(nox.activity(7)[0].type, 'would_stop');
});

test('tampering is caught for bodies that are not JSON too', async (t) => {
  const { url, connect } = await start(t);
  const d = await connect();
  await d.call('POST', '/api/login', { trusted: true });
  const out = await d.call('POST', '/api/pay', { amount: 1 }, { sentBody: { amount: 9 }, headers: { 'content-type': 'text/plain' } });
  assert.equal(out.data.code, 'session_ended', url);
});

test('a failing activity listener does not break requests', async (t) => {
  t.mock.method(console, 'error', () => {});
  const { nox, connect } = await start(t);
  nox.onActivity(() => { throw new Error('boom'); });
  nox.onActivity(async () => { throw new Error('boom'); });
  const d = await connect();
  assert.equal((await d.call('POST', '/api/login', { trusted: true })).status, 200);
});

test('setup mistakes are explained', async (t) => {
  assert.throws(() => createNoxOne({ origin: 'http://app.example.com' }), /https/);
  assert.throws(() => createNoxOne({ origin: 'http://localhost', mode: 'off' }), /mode/);
  const { nox, connect } = await start(t, {}, (app) => app.use('/api', express.json()));
  assert.throws(() => nox.guard('writes'), /'read' or 'sensitive'/);
  const d = await connect();
  assert.match((await d.call('POST', '/api/login', { trusted: true })).data.error, /before express\.json/);
});

test('on https the cookie is Secure and locked to the host', async (t) => {
  const { url } = await start(t, { origin: 'https://app.example.com' });
  const { publicKey } = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  const jwk = await crypto.subtle.exportKey('jwk', publicKey);
  const res = await fetch(`${url}/noxone/hello`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jwk }) });
  assert.match(res.headers.get('set-cookie'), /^__Host-noxone=.*HttpOnly; SameSite=Strict; Path=\/;.*Secure$/);
});
