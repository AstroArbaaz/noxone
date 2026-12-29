import assert from 'node:assert/strict';
import test from 'node:test';
import { createEngineHost, UnknownSubject } from '../src/engine-host.js';
import { startEngineServer } from '../src/engine-server.js';
import { createRemoteEngine } from '../src/engines/remote.js';
import { decide } from '../src/policy.js';

const reading = (label) => ({ score: { human: 0.1, unsure: 0.5, automated: 0.9 }[label], label, against: [], for: [] });
const human = () => reading('human');
const fake = (over = {}) => ({ open() {}, observe: human, read: human, confirmed: human, close() {}, ...over });
const host = (engine, options) => createEngineHost(engine, { timeoutMs: 30, log() {}, ...options }).subject({ ua: 'x' });
const outcome = (h, kind) => decide({ human: h, sameUser: { state: 'confirmed', reasons: [] }, telemetryAgeMs: 0, kind }).outcome;
const down = () => { throw new Error('down'); };

test('every kind of engine failure means a passkey for sensitive actions, never trust', async () => {
  const failures = {
    throws: down,
    'never answers': () => new Promise(() => {}),
    'answers nothing': () => null,
    'unknown label': () => ({ score: 0.1, label: 'trusted' }),
    'score out of range': () => ({ score: -3, label: 'human' }),
    'score not a number': () => ({ score: '0.1', label: 'human' }),
  };
  for (const [name, read] of Object.entries(failures)) {
    const s = host(fake({ read }));
    await s.observe({}); // looked human just before the failure
    const h = await s.read();
    assert.equal(h.label, 'unsure', name);
    assert.equal(outcome(h, 'sensitive'), 'step_up', name);
    assert.equal(outcome(h, 'read'), 'allow', name);
  }
});

test('an outage does not release a session marked as automated, but a passkey does', async () => {
  const s = host(fake({ observe: () => reading('automated'), read: down, confirmed: down }));
  await s.observe({});
  assert.equal(outcome(await s.read(), 'read'), 'paused');
  await s.confirmed();
  assert.equal((await s.read()).label, 'unsure');
});

test('a passkey confirmed during an outage reaches the engine afterwards', async () => {
  let up = false;
  const calls = [];
  const s = host(fake({ confirmed() { if (!up) down(); calls.push('confirmed'); return human(); }, read() { calls.push('read'); return human(); } }));
  await s.confirmed();
  up = true;
  await s.read();
  assert.deepEqual(calls, ['confirmed', 'read']);
});

test('an engine that restarted is given the session again', async () => {
  const known = new Set();
  const s = host(fake({ open: (id) => { known.add(id); }, read(id) { if (!known.has(id)) throw new UnknownSubject(); return human(); } }));
  assert.equal((await s.read()).label, 'human');
  known.clear();
  assert.equal((await s.read()).label, 'human');
});

test('repeated failures stop the calls for a while, then it recovers', async () => {
  let calls = 0, up = false;
  const s = host(fake({ read() { calls++; if (!up) down(); return human(); } }), { tripAfter: 3, retryMs: 60 });
  for (let i = 0; i < 10; i++) assert.equal((await s.read()).label, 'unsure');
  assert.equal(calls, 3);
  up = true;
  await new Promise((r) => setTimeout(r, 90));
  assert.equal((await s.read()).label, 'human');
});

test('failed telemetry does not count as recent activity', async () => {
  const s = host(fake({ observe: down }));
  await s.observe({});
  assert.equal(s.lastTelemetryAt, 0);
});

test('an engine only receives the published data', async () => {
  const got = [];
  const s = host(fake({ open(id, context) { got.push(context); }, observe(id, t) { got.push(t); return human(); } }));
  await s.observe({ typing: { keys: 3, text: 'secret' }, fieldValue: 'secret', pointer: { samples: 'secret', x: 10 } });
  assert.deepEqual(got[0], { ua: 'x', platform: '' });
  assert.deepEqual(Object.keys(got[1]), ['pointer', 'clicks', 'typing', 'environment']);
  assert.equal(got[1].typing.keys, 3);
  assert.ok(!JSON.stringify(got).includes('secret'));
  assert.ok(!('x' in got[1].pointer));
});

test('a remote engine needs https and a key', () => {
  assert.throws(() => createRemoteEngine({ url: 'http://engine.example', key: 'k' }), /https/);
  assert.throws(() => createRemoteEngine({ url: 'https://engine.example' }), /ENGINE_KEY/);
});

test('an engine service can check many keys, and keeps customers apart', async (t) => {
  const seen = [];
  const engine = fake({ open(id) { seen.push(id); } });
  const keys = { 'key-a': { customer: 'a' }, 'key-b': { customer: 'b' }, 'key-old': { status: 402, code: 'key_expired' } };
  const server = await startEngineServer({ authorize: (key) => keys[key] ?? {}, engine, port: 0 });
  t.after(() => { server.close(); server.closeAllConnections(); });
  const read = async (key) => {
    const logged = [];
    const s = createEngineHost(createRemoteEngine({ url: `http://127.0.0.1:${server.address().port}`, key }), { timeoutMs: 2000, log: (m) => logged.push(m) }).subject({});
    return { label: (await s.read()).label, logged: logged.join() };
  };
  assert.equal((await read('key-a')).label, 'human');
  assert.equal((await read('key-b')).label, 'human');
  assert.deepEqual(seen.map((id) => id.split(':')[0]), ['a', 'b']);
  const old = await read('key-old'), wrong = await read('nope');
  assert.deepEqual([old.label, wrong.label], ['unsure', 'unsure']);
  assert.match(old.logged, /expired/);
  assert.match(wrong.logged, /did not accept/);
});
