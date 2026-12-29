import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { startEngineServer } from '../src/engine-server.js';
import { device as connect, HUMAN } from './device.js';
import { startServer } from './start-server.js';

let server;
before(async () => { server = await startServer(); });
after(() => server?.stop());

const PASSWORD = 'made-up-demo-pass';
const device = (app = server) => connect(app.url);

test('a tampered request body is refused and moves no money', async () => {
  const d = await device();
  const who = { name: 'tamper', password: PASSWORD };
  assert.equal((await d.call('POST', '/api/signup', who)).status, 200);
  await d.call('POST', '/noxone/telemetry', HUMAN);
  const out = await d.call('POST', '/api/transfer', { amount: 1 }, { sentBody: { amount: 900 } });
  assert.equal(out.status, 401);
  assert.equal(out.data.code, 'session_ended');

  await d.hello();
  assert.equal((await d.call('POST', '/api/login', who)).status, 200);
  assert.equal((await d.call('GET', '/api/account')).data.balance, 1000);
});

test('the log says "Allowed" only when the action went through', async () => {
  const d = await device();
  await d.call('POST', '/api/signup', { name: 'logger', password: PASSWORD });
  await d.call('POST', '/noxone/telemetry', HUMAN);
  const top = async () => (await d.call('POST', '/noxone/telemetry', {})).data.log[0].text;

  assert.equal((await d.call('POST', '/api/transfer', { amount: 0 })).status, 400);
  assert.match(await top(), /^Not completed \/api\/transfer/);
  assert.equal((await d.call('POST', '/api/transfer', { amount: 25 })).status, 200);
  assert.match(await top(), /^Allowed \/api\/transfer/);
});

test('an old challenge signed by the right device runs nothing but keeps the session', async () => {
  const d = await device();
  const beforeLogin = d.challenge;
  await d.call('POST', '/api/signup', { name: 'tabs', password: PASSWORD });
  await d.call('POST', '/noxone/telemetry', HUMAN);
  const out = await d.call('POST', '/api/transfer', { amount: 25 }, { challenge: beforeLogin });
  assert.equal(out.data.code, 'stale_challenge');
  const account = await d.call('GET', '/api/account');
  assert.equal(account.status, 200);
  assert.equal(account.data.balance, 1000);
});

test('an old challenge signed by another device still ends the session', async () => {
  const d = await device(), thief = await device();
  await d.call('POST', '/api/signup', { name: 'victim', password: PASSWORD });
  thief.cookie = d.cookie;
  assert.equal((await thief.call('GET', '/api/account')).data.code, 'session_ended');
  assert.equal((await d.call('GET', '/api/account')).data.code, 'session_ended');
});

test('a remote engine outage falls back to passkeys, then recovers', async (t) => {
  const key = 'test-key-for-this-run-only';
  let engine = await startEngineServer({ key, port: 0 });
  const { port } = engine.address();
  const stopEngine = () => new Promise((done) => { engine.close(done); engine.closeAllConnections(); });
  const app = await startServer({ ENGINE_URL: `http://127.0.0.1:${port}`, ENGINE_KEY: key });
  t.after(async () => { app.stop(); await stopEngine(); });

  const d = await device(app);
  await d.call('POST', '/api/signup', { name: 'outage', password: PASSWORD });
  await d.call('POST', '/noxone/telemetry', HUMAN);
  assert.equal((await d.call('POST', '/api/transfer', { amount: 25 })).status, 200);

  await stopEngine();
  const blocked = await d.call('POST', '/api/transfer', { amount: 25 });
  assert.equal(blocked.data.code, 'step_up');
  assert.match(blocked.data.why, /unavailable/);
  assert.equal((await d.call('GET', '/api/account')).data.balance, 975);

  engine = await startEngineServer({ key, port }); // restarted, so it has forgotten everyone
  await d.call('POST', '/noxone/telemetry', HUMAN);
  assert.equal((await d.call('POST', '/api/transfer', { amount: 25 })).status, 200);
});
