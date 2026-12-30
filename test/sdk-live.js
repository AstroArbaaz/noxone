// Proves the SDK works outside this repository: packs it, installs it in a new
// temporary project, runs the examples from docs/SDK.md and docs/BROWSER.md in a real browser, and
// deletes the project. Needs internet, and Chromium as for `npm run attack`.
//   KEEP=1 npm run test:sdk   keeps the project so you can look at it
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { chromium } from 'playwright';
import { handClick, handType, passkeyDevice } from './hand.js';
import { startServer } from './start-server.js';

const run = promisify(execFile);
const repo = fileURLToPath(new URL('..', import.meta.url));
const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'noxone-sdk-'));
const cleanup = [];
let failed = 0;
async function check(name, fn) {
  try { await fn(); console.log(`PASS  ${name}`); } catch (err) { failed++; console.log(`FAIL  ${name}\n      ${err.stack}`); }
}

try {
  const { stdout } = await run('npm', ['pack', '--json', '--pack-destination', dir], { cwd: repo });
  const packed = JSON.parse(stdout);
  const { filename } = Array.isArray(packed) ? packed[0] : Object.values(packed)[0];
  const guide = await fs.readFile(path.join(repo, 'docs/SDK.md'), 'utf8');
  const files = [...guide.matchAll(/<!-- file: ([\w.]+) -->\n```\w+\n([\s\S]*?)\n```/g)];
  assert.deepEqual(files.map((f) => f[1]), ['server.js', 'index.html']);
  for (const [, name, code] of files) await fs.writeFile(path.join(dir, name), code);
  await fs.writeFile(path.join(dir, 'package.json'), JSON.stringify({ name: 'disposable', private: true, type: 'module' }));
  await run('npm', ['install', `./${filename}`, 'express', 'esbuild', '--no-audit', '--no-fund'], { cwd: dir });
  console.log(`Installed ${filename} in ${dir}`);

  const adminPort = 20_000 + Math.floor(Math.random() * 20_000);
  const server = await startServer({ ADMIN_PORT: String(adminPort) }, path.join(dir, 'server.js'));
  cleanup.push(() => server.stop());
  const lookUp = async (user) => (await fetch(`http://127.0.0.1:${adminPort}/users/${user}`)).json();
  const [person, robot] = await Promise.all([
    chromium.launch({ executablePath: process.env.CHROME_PATH, args: ['--disable-blink-features=AutomationControlled'] }),
    chromium.launch({ executablePath: process.env.CHROME_PATH }),
  ]);
  cleanup.push(() => person.close(), () => robot.close());
  const open = async (browser, options) => {
    const page = await (await browser.newContext(options)).newPage();
    page.setDefaultTimeout(10_000);
    page.errors = [];
    page.on('pageerror', (e) => page.errors.push(e.message));
    await page.goto(server.url);
    await page.waitForResponse((r) => r.url().endsWith('/api/me'));
    return page;
  };
  const userAgent = 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36';

  await Promise.all([
    check('A person signs up, transfers with no prompt, and uses a passkey to change email', async () => {
      const page = await open(person, { userAgent });
      const reports = [];
      page.on('response', async (r) => { if (r.url().endsWith('/telemetry')) reports.push(await r.text().catch(() => '')); });
      await passkeyDevice(page);
      await handType(page, '[name=name]', 'ana'); await handType(page, '[name=password]', 'made-up-pass');
      await handClick(page, '[value=signup]');
      await page.locator('#app').waitFor();
      await handClick(page, '#addPasskey'); await page.getByText('Passkey added').waitFor();
      await handClick(page, '#transfer'); await page.getByText('Transferred').waitFor();
      assert.equal(await page.locator('#balance').innerText(), '975');
      await handClick(page, '#email'); await page.getByText('Email changed').waitFor();

      const { sessions: [s], activity } = await lookUp('ana');
      const happened = activity.map((e) => `${e.type} ${e.path ?? ''}`.trim()).reverse();
      assert.deepEqual(happened, ['login', 'passkey_added', 'allowed /api/transfer', 'stopped /api/email', 'passkey_confirmed', 'allowed /api/email']);
      assert.equal(s.sameUser.state, 'confirmed');
      assert.ok(s.input, 'the last activity report is available');
      console.log(`      developer view: looks ${s.looks} (${s.score}); ${happened.join(', ')}`);
      assert.ok(reports.length > 0 && reports.every((r) => r === '{"ok":true}'), 'no scores reach the browser');

      await fetch(`http://127.0.0.1:${adminPort}/sessions/${s.id}/end`, { method: 'POST' });
      await page.getByText('Your session has ended').waitFor();
      assert.deepEqual(page.errors, []);
    }),
    check('An automated browser is paused, and the developer can see why', async () => {
      const page = await open(robot);
      await page.fill('[name=name]', 'bot'); await page.fill('[name=password]', 'made-up-pass'); await page.click('[value=signup]');
      await page.getByText('Paused.').waitFor();
      const { sessions: [s] } = await lookUp('bot');
      assert.equal(s.looks, 'automated');
      console.log(`      developer view: looks ${s.looks} (${s.score}); ${s.reasons.against.join(', ')}`);
    }),
    check('A copied cookie is useless', async () => {
      const page = await open(person, { userAgent });
      await page.fill('[name=name]', 'eve'); await page.fill('[name=password]', 'made-up-pass'); await page.locator('[value=signup]').press('Enter');
      await page.locator('#app').waitFor();
      const { value } = (await page.context().cookies()).find((c) => c.name === 'noxone');
      assert.equal((await fetch(`${server.url}/api/me`, { headers: { cookie: `noxone=${value}` } })).status, 401);
      const { sessions, activity } = await lookUp('eve');
      assert.equal(sessions.length, 0);
      assert.equal(activity[0].type, 'alert');
    }),
    check('The browser SDK works with a bundler', async () => {
      const [, shared] = /```js\n(\/\/ nox\.js[\s\S]*?)\n```/.exec(await fs.readFile(path.join(repo, 'docs/BROWSER.md'), 'utf8'));
      await fs.writeFile(path.join(dir, 'nox.js'), shared);
      await fs.writeFile(path.join(dir, 'entry.js'), "import { nox } from './nox.js';\nwindow.started = nox.then((n) => n.request('GET', '/api/me'));\n");
      await run(path.join(dir, 'node_modules/.bin/esbuild'), ['entry.js', '--bundle', '--outfile=bundle.js'], { cwd: dir });
      const page = await (await person.newContext({ userAgent })).newPage();
      await page.route('**/bundled', (r) => r.fulfill({ contentType: 'text/html', body: '<!doctype html><title>x</title>' }));
      await page.goto(`${server.url}/bundled`);
      await page.addScriptTag({ path: path.join(dir, 'bundle.js') });
      assert.equal(await page.evaluate(async () => (await window.started).data.code), 'login_required');
    }),
  ]);
} catch (err) { failed++; console.log(`FAIL  setup\n      ${err.stack}`); } finally {
  await Promise.all(cleanup.map((fn) => fn()));
  if (process.env.KEEP) console.log(`Kept ${dir}`);
  else { await fs.rm(dir, { recursive: true, force: true }); console.log('Deleted the temporary project'); }
}
process.exit(failed ? 1 : 0);
