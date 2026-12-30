// Proves the gateway works with apps in other languages: installs it in a new
// temporary project, runs each example behind it, and uses it in a real browser.
import assert from 'node:assert/strict';
import { execFile, spawn } from 'node:child_process';
import { once } from 'node:events';
import fs from 'node:fs/promises';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { chromium } from 'playwright';
import { handClick, handType, passkeyDevice } from './hand.js';

const run = promisify(execFile), repo = fileURLToPath(new URL('..', import.meta.url));
const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'noxone-gateway-'));
const NOXONE_SECRET = 'live-test-shared-secret', NOXONE_ADMIN_KEY = 'live-test-admin-secret';
const APPS = { Python: ['python3', 'examples/python/app.py'], Ruby: ['ruby', 'examples/ruby/app.rb'] };
const userAgent = 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36';
const cleanup = [];
let failed = 0;

async function freePort() {
  const s = net.createServer().listen(0, '127.0.0.1');
  await once(s, 'listening');
  const { port } = s.address();
  await new Promise((r) => s.close(r));
  return port;
}
function start(command, args, env, cwd) {
  const child = spawn(command, args, { cwd, env: { ...process.env, ...env }, stdio: ['ignore', 'pipe', 'pipe'] });
  cleanup.push(() => child.kill());
  return new Promise((resolve, reject) => {
    let err = '';
    child.stderr.on('data', (d) => { err += d; });
    child.stdout.once('data', () => resolve(child));
    child.on('error', reject);
    child.on('exit', (code) => reject(new Error(`${command} stopped (${code}): ${err}`)));
  });
}

async function checkApp(language, [command, file], person, robot) {
  const [appPort, port, adminPort] = [await freePort(), await freePort(), await freePort()];
  const url = `http://localhost:${port}`, home = path.join(dir, language);
  await fs.mkdir(home);
  const config = JSON.parse(await fs.readFile(path.join(repo, 'examples/noxone.json'), 'utf8'));
  await fs.writeFile(path.join(home, 'noxone.json'), JSON.stringify({ ...config, origin: url, upstream: `http://127.0.0.1:${appPort}`, listen: { port }, admin: { port: adminPort } }));
  await start(command, [path.join(dir, 'node_modules/noxone', file)], { PORT: String(appPort), NOXONE_SECRET }, home);
  await start(path.join(dir, 'node_modules/.bin/noxone-gateway'), [], { NOXONE_SECRET, NOXONE_ADMIN_KEY, PORT: String(port) }, home);
  const headers = { authorization: `Bearer ${NOXONE_ADMIN_KEY}` };
  const lookUp = async (user) => (await fetch(`http://127.0.0.1:${adminPort}/users/${user}`, { headers })).json();

  const context = await person.newContext({ userAgent }), page = await context.newPage();
  page.setDefaultTimeout(10_000);
  const errors = [];
  page.on('pageerror', (e) => errors.push(e.message));
  const ready = page.waitForResponse((r) => r.url().endsWith('/api/me'));
  await page.goto(url); await ready;
  await passkeyDevice(page);
  await handType(page, '[name=name]', 'ana'); await handType(page, '[name=password]', 'made-up-pass');
  await handClick(page, '[value=signup]'); await page.locator('#app').waitFor();
  await handClick(page, '#addPasskey'); await page.getByText('Passkey added').waitFor();
  await handClick(page, '#transfer'); await page.getByText('Transferred').waitFor();
  assert.equal(await page.locator('#balance').innerText(), '975');
  await handClick(page, '#email'); await page.getByText('Email changed').waitFor();
  const { activity } = await lookUp('ana');
  assert.deepEqual(activity.map((e) => `${e.type} ${e.path ?? ''}`.trim()).reverse(), ['login', 'passkey_added', 'allowed /api/transfer', 'stopped /api/email', 'passkey_confirmed', 'allowed /api/email']);

  // Skipping the gateway, or lying to it, gets nothing.
  const lie = { 'x-noxone-user': 'ana', 'x-noxone-secret': 'wrong' };
  assert.equal((await fetch(`http://127.0.0.1:${appPort}/api/me`, { headers: lie })).status, 403);
  assert.equal((await fetch(`${url}/api/me`, { headers: lie })).status, 401);
  const { value } = (await context.cookies()).find((c) => c.name === 'noxone');
  assert.equal((await fetch(`${url}/api/me`, { headers: { cookie: `noxone=${value}` } })).status, 401);
  assert.equal((await lookUp('ana')).activity[0].type, 'alert');
  assert.deepEqual(errors, []);

  const bot = await (await robot.newContext()).newPage();
  bot.setDefaultTimeout(10_000);
  const botReady = bot.waitForResponse((r) => r.url().endsWith('/api/me'));
  await bot.goto(url); await botReady;
  await bot.fill('[name=name]', 'bot'); await bot.fill('[name=password]', 'made-up-pass'); await bot.click('[value=signup]');
  await bot.getByText('Paused.').waitFor();
}

try {
  const { stdout } = await run('npm', ['pack', '--json', '--pack-destination', dir], { cwd: repo });
  const packed = JSON.parse(stdout);
  const { filename } = Array.isArray(packed) ? packed[0] : Object.values(packed)[0];
  await fs.writeFile(path.join(dir, 'package.json'), JSON.stringify({ name: 'disposable', private: true }));
  await run('npm', ['install', `./${filename}`, '--no-audit', '--no-fund'], { cwd: dir });
  const [person, robot] = await Promise.all([
    chromium.launch({ executablePath: process.env.CHROME_PATH, args: ['--disable-blink-features=AutomationControlled'] }),
    chromium.launch({ executablePath: process.env.CHROME_PATH }),
  ]);
  cleanup.push(() => person.close(), () => robot.close());
  await Promise.all(Object.entries(APPS).map(async ([language, app]) => {
    try { await checkApp(language, app, person, robot); console.log(`PASS  ${language} behind the gateway`); } catch (err) { failed++; console.log(`FAIL  ${language}\n      ${err.stack}`); }
  }));
} catch (err) { failed++; console.log(`FAIL  setup\n      ${err.stack}`); } finally {
  await Promise.all(cleanup.map((fn) => fn()));
  await fs.rm(dir, { recursive: true, force: true });
}
process.exit(failed ? 1 : 0);
