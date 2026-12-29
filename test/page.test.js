// Needs `npx playwright install chromium` once.
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import { chromium } from 'playwright';
import { startServer } from './start-server.js';

const PASSWORD = 'made-up-demo-pass';
const plainUA = 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36';
let server, plain, automated;
before(async () => {
  server = await startServer();
  const executablePath = process.env.CHROME_PATH;
  [plain, automated] = await Promise.all([
    chromium.launch({ executablePath, args: ['--disable-blink-features=AutomationControlled'] }),
    chromium.launch({ executablePath }),
  ]);
});
after(async () => { await Promise.all([plain?.close(), automated?.close()]); server?.stop(); });

async function open(context) {
  const page = await context.newPage();
  page.setDefaultTimeout(8000);
  await page.goto(server.url);
  await page.locator('#login').waitFor();
  return page;
}
async function submit(page, name, action) {
  await page.fill('[name=name]', name);
  await page.fill('[name=password]', PASSWORD);
  await page.locator(`[value=${action}]`).press('Enter');
}

describe('page', { concurrency: true }, () => {
  test('a paused user without a passkey can still sign out', async () => {
    const page = await open(await automated.newContext());
    await submit(page, 'paused', 'signup');
    await page.locator('#paused').waitFor();
    assert.match(await page.locator('#message').innerText(), /no passkey/);
    await page.reload();
    await page.locator('#paused').waitFor();
    await page.locator('#pausedLogout').click();
    await page.locator('#login').waitFor();
  });

  test('after a session ends, signing in works without a reload', async () => {
    const context = await plain.newContext({ userAgent: plainUA });
    const page = await open(context);
    await submit(page, 'ended', 'signup');
    await page.locator('#account').waitFor();
    const sid = (await context.cookies()).find((c) => c.name === 'noxone').value;
    await fetch(`${server.url}/api/account`, { headers: { cookie: `noxone=${sid}` } });
    await page.getByText('Your session has ended. Sign in again.').waitFor();
    await submit(page, 'ended', 'login');
    await page.locator('#account').waitFor();
  });

  test('signing in on one tab survives another open tab', async () => {
    const context = await plain.newContext({ userAgent: plainUA });
    const first = await open(context), second = await open(context);
    await submit(second, 'twotabs', 'signup');
    await second.locator('#account').waitFor();
    await first.waitForResponse((r) => r.url().endsWith('/noxone/telemetry') && r.ok());
    await second.reload();
    await second.locator('#account').waitFor();
    assert.equal(await second.locator('#message').innerText(), '');
  });

  test('blocked cookies stop the retries instead of looping', async () => {
    const page = await (await plain.newContext({ userAgent: plainUA })).newPage();
    let hellos = 0;
    page.on('request', (r) => { if (r.url().endsWith('/noxone/hello')) hellos++; });
    await page.route('**/noxone/hello', async (route) => {
      const res = await route.fetch();
      const headers = res.headers();
      delete headers['set-cookie'];
      await page.context().clearCookies(); // route.fetch stores the cookie itself
      await route.fulfill({ response: res, headers });
    });
    await page.goto(server.url);
    await page.getByText('Check that cookies are allowed').waitFor({ timeout: 8000 });
    const settled = hellos;
    await page.waitForTimeout(3500);
    assert.equal(hellos, settled);
  });
});
