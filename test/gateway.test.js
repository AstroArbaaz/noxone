import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { canonicalPath, compileRules, createGateway, listen } from '../src/gateway.js';
import { sqliteStore } from '../src/sqlite-store.js';
import { device, HUMAN } from './device.js';

const secret = 'gateway-test-secret', adminKey = 'gateway-admin-secret';
const stop = (server) => { server.close(); server.closeAllConnections(); };

// An app that records what reaches it, behind a gateway.
async function start(t, options = {}) {
  const got = [];
  const upstream = http.createServer(async (req, res) => {
    const chunks = []; for await (const c of req) chunks.push(c);
    got.push({ method: req.method, url: req.url, headers: req.headers, body: Buffer.concat(chunks).toString() });
    res.setHeader('content-type', 'application/json');
    res.setHeader('set-cookie', ['theme=dark', 'lang=en']);
    if (req.url === '/api/login') res.setHeader('x-noxone-login', new URLSearchParams({ id: 'zoë 1', trusted: '1' }).toString());
    if (req.url === '/api/fail') { res.statusCode = 401; res.setHeader('x-noxone-login', 'id=evil&trusted=1'); }
    if (req.url === '/api/logout') res.setHeader('x-noxone-logout', '1');
    res.end(JSON.stringify({ reached: req.url }));
  });
  await new Promise((r) => upstream.listen(0, '127.0.0.1', r));
  const gateway = createGateway({
    origin: 'http://localhost', upstream: `http://127.0.0.1:${upstream.address().port}`, secret,
    rules: [{ path: '/api/login', guard: 'public' }, { path: '/api/fail', guard: 'public' }, { method: 'POST', path: '/api/pay/:id', guard: 'sensitive' }, { method: 'POST', path: '/api/email', guard: 'always' }],
    ...options,
  });
  const server = await listen(gateway.app, 0, '127.0.0.1'), admin = await listen(gateway.adminApp(adminKey), 0, '127.0.0.1');
  t.after(() => [upstream, server, admin].forEach(stop));
  return { got, upstream, url: `http://127.0.0.1:${server.address().port}`, adminUrl: `http://127.0.0.1:${admin.address().port}` };
}

test('the app sees who the user is, and only what the rules allow', async (t) => {
  const { got, url } = await start(t);
  const d = await device(url);
  assert.equal((await d.call('GET', '/api/me')).data.code, 'login_required');
  assert.equal(got.length, 0);
  assert.equal((await d.call('POST', '/api/login', {})).status, 200);
  assert.equal((await d.call('GET', '/api/me?x=1')).data.reached, '/api/me?x=1');
  const seen = got.at(-1).headers;
  assert.equal(decodeURIComponent(seen['x-noxone-user']), 'zoë 1');
  assert.equal(seen['x-noxone-secret'], secret);
  assert.ok(!('cookie' in seen) && !('x-proof' in seen));

  const before = got.length;
  assert.equal((await d.call('POST', '/api/pay/7', { amount: 5 })).data.code, 'step_up');
  assert.equal(got.length, before, 'a stopped request never reaches the app');
  await d.call('POST', '/noxone/telemetry', HUMAN);
  assert.equal((await d.call('POST', '/api/pay/7', { amount: 5 })).status, 200);
  assert.equal(got.at(-1).body, '{"amount":5}');
  assert.equal((await d.call('POST', '/api/email', {})).data.code, 'step_up');
  await d.call('POST', '/api/logout', {});
  assert.equal((await d.call('GET', '/api/me')).status, 401);
});

test('nobody can pretend to be the gateway or change the request after the check', async (t) => {
  const { got, url } = await start(t);
  const headers = { 'x-noxone-user': 'ana', x_noxone_user: 'ana', 'x-noxone-secret': 'x', 'x-http-method-override': 'DELETE', 'x-original-url': '/api/pay/7', cookie: 'a=1; noxone=stolen; b=2' };
  const page = await fetch(`${url}/`, { headers });
  assert.equal(page.status, 200);
  assert.deepEqual(page.headers.getSetCookie(), ['theme=dark', 'lang=en']);
  const seen = got.at(-1).headers;
  assert.equal(seen['x-noxone-secret'], secret);
  assert.equal(seen.cookie, 'a=1; b=2');
  for (const h of ['x-noxone-user', 'x_noxone_user', 'x-http-method-override', 'x-original-url']) assert.ok(!(h in seen), h);

  const d = await device(url);
  await d.call('POST', '/api/fail', {});
  assert.equal((await d.call('GET', '/api/me')).data.code, 'login_required', 'a failed login signs nobody in');
});

test('odd spellings of a path cannot slip past a rule', async (t) => {
  for (const bad of ['//api/pay/7', '/api//pay/7', '/api/%2e%2e/x', '/x/../api', '/api%2fpay', '/api\\pay', '/api/pay;x', '/api/%2570ay', '/api/%zz', '/api/\u00e9']) assert.equal(canonicalPath(bad), null, bad);
  for (const same of ['/api/pay/7', '/API/Pay/7', '/api/%70ay/7', '/api/pay/7/', '/api/pay/7?x=//']) assert.equal(canonicalPath(same), '/api/pay/7', same);
  const { got, url } = await start(t);
  const { port } = new URL(url);
  const status = (p) => new Promise((resolve, reject) => { http.get({ port, host: '127.0.0.1', path: p }, (r) => { r.resume(); resolve(r.statusCode); }).on('error', reject); });
  assert.equal(await status('/API/me'), 401);
  assert.equal(await status('/%61pi/me'), 401);
  assert.equal(await status('/x/../api/me'), 400);
  assert.equal(got.length, 0);
});

test('anything not listed is guarded', () => {
  const guard = compileRules([{ method: 'post', path: '/api/open/*', guard: 'public' }]);
  assert.equal(guard('GET', '/api/new'), 'read');
  assert.equal(guard('HEAD', '/api/new'), 'read');
  assert.equal(guard('DELETE', '/api/new'), 'sensitive');
  assert.equal(guard('POST', '/api/open/a/b'), 'public');
  assert.equal(guard('POST', '/api/opened'), 'sensitive');
  assert.throws(() => compileRules([{ path: '/api/x', guard: 'none' }]), /needs a guard/);
});

test('an app that is down gives a clear error', async (t) => {
  const { url, upstream } = await start(t);
  stop(upstream);
  const res = await fetch(`${url}/`);
  assert.deepEqual([res.status, (await res.json()).code], [502, 'app_unavailable']);
});

test('sessions and activity can be read from any language, with the key', async (t) => {
  const { url, adminUrl } = await start(t);
  const d = await device(url);
  await d.call('POST', '/api/login', {});
  const user = `${adminUrl}/users/${encodeURIComponent('zoë 1')}`, headers = { authorization: `Bearer ${adminKey}` };
  assert.equal((await fetch(user)).status, 401);
  const { sessions, activity } = await (await fetch(user, { headers })).json();
  assert.equal(activity[0].type, 'login');
  assert.deepEqual(await (await fetch(`${adminUrl}/sessions/${sessions[0].id}/end`, { method: 'POST', headers })).json(), { ended: true });
  assert.equal((await d.call('GET', '/api/me')).status, 401);
});

test('passkeys and devices survive a restart', async (t) => {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'noxone-store-'));
  t.after(() => fs.rm(dir, { recursive: true }));
  const file = path.join(dir, 'x.db'), key = { id: 'k', publicKey: new Uint8Array([1, 2, 3]), counter: 0, transports: ['internal'] };
  const a = sqliteStore(file);
  await a.savePasskey(7, key); await a.rememberDevice(7, 'd'); await a.rememberDevice(7, 'd'); await a.updateCounter(7, 'k', 5);
  a.close();
  const b = sqliteStore(file);
  assert.deepEqual(await b.getPasskeys('7'), [{ ...key, counter: 5 }]);
  assert.deepEqual([await b.isKnownDevice(7, 'd'), await b.isKnownDevice(8, 'd')], [true, false]);
  b.close();
});
