// Attacks the running demo with a real browser. Start the server first, then:
//   npx playwright install chromium   (once)
//   npm run attack
// Only ever points at localhost.
import { chromium } from 'playwright';
import { handClick, handType, passkeyDevice, wait } from './hand.js';

const URL = `http://localhost:${process.env.PORT ?? 3000}`;
const results = [];
const report = (name, expected, got) => {
  const ok = expected.test(got);
  results.push(ok);
  console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}\n      ${got}`);
};
const unique = (n) => `${n}${Date.now().toString(36)}`;
const PASSWORD = 'made-up-demo-pass';

const launch = (args = []) => chromium.launch({ headless: true, executablePath: process.env.CHROME_PATH, args });
const plainUA = 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36';

const text = (page, id) => page.locator(`#${id}`).innerText();
const state = async (page) => `${await text(page, 'score')} ${await text(page, 'label')}; balance ${await text(page, 'balance').catch(() => '-')}; "${await text(page, 'message')}"`;

async function signUp(page, name, hand) {
  await page.goto(URL);
  await page.locator('#login').waitFor();
  if (hand) {
    await handType(page, '[name=name]', name); await handType(page, '[name=password]', PASSWORD); await handClick(page, '[value=signup]');
  } else {
    await page.fill('[name=name]', name); await page.fill('[name=password]', PASSWORD); await page.click('[value=signup]');
  }
}

const hidden = await launch(['--disable-blink-features=AutomationControlled']);
const open = await launch();

try {
  { // 1. Ordinary automation, no disguise
    const page = await (await open.newContext()).newPage();
    await signUp(page, unique('bot'), false);
    await wait(1500);
    report('Plain automated browser is paused', /Automated;.*(paused|no passkey)/i, await state(page));
  }

  { // 2. Flags hidden, but still clicks and types like a script
    const page = await (await hidden.newContext({ userAgent: plainUA })).newPage();
    const name = unique('sly');
    await page.goto(URL);
    await page.locator('#login').waitFor();
    await page.click('[name=name]'); await page.keyboard.type(name);
    await page.click('[name=password]'); await page.keyboard.type(PASSWORD);
    await page.click('[value=signup]');
    await wait(1500);
    report('Disguised browser with scripted input is paused', /Automated;.*(paused|no passkey)/i, await state(page));
  }

  // The "real user" in the next tests is simulated with hand-like input.
  const victim = await hidden.newContext({ userAgent: plainUA });
  const page = await victim.newPage();
  const device = await passkeyDevice(page);
  const name = unique('ana');
  await signUp(page, name, true);
  await page.locator('#account').waitFor();
  await handClick(page, '#addPasskey');
  await page.getByText('Passkey added.').waitFor({ timeout: 5000 });
  await handClick(page, '#transfer button');
  await wait(1200);
  report('Hand-like user transfers with no prompt', /Human; balance 975/, await state(page));

  await handClick(page, '#email button');
  await wait(1200);
  report('Changing email asks for the passkey, then works', /Email changed/, `${await text(page, 'message')} | ${await text(page, 'log')}`.replaceAll('\n', ' ').slice(0, 260));

  await device.present(false);
  await handClick(page, '#email button');
  await wait(1500);
  report('Email change fails if the passkey owner does not approve', /Not confirmed/, await text(page, 'message'));
  await device.present(true);

  { // 3. Known password, new device, hand-like input
    const thief = await (await hidden.newContext({ userAgent: plainUA })).newPage();
    await thief.goto(URL);
    await thief.locator('#login').waitFor();
    await handType(thief, '[name=name]', name); await handType(thief, '[name=password]', PASSWORD); await handClick(thief, '[value=login]');
    await thief.locator('#account').waitFor();
    await handClick(thief, '#transfer button');
    await thief.getByText('Not confirmed').waitFor({ timeout: 90_000 }).catch(() => {});
    report('Stolen password on a new device cannot transfer', /balance 975/, `${await state(thief)} | ${await text(thief, 'same')}`);
  }

  { // 4. Telemetry script blocked: page calls the API with telemetry suppressed
    const out = await page.evaluate(async () => {
      const { NoxOne } = await import('/noxone/client.js');
      const s = await NoxOne.start({ onConfirm: async () => ({ ok: false }), intervalMs: 1e9 });
      return s.loggedIn;
    });
    await page.route('**/noxone/telemetry', (r) => r.abort());
    await wait(21_000);
    const res = await page.evaluate(async () => {
      const { NoxOne } = await import('/noxone/client.js');
      const s = await NoxOne.start({ onConfirm: async () => ({ ok: false }), intervalMs: 1e9 });
      return (await s.signed('POST', '/api/transfer', { amount: 1 })).data;
    });
    await page.unroute('**/noxone/telemetry');
    report('Blocking telemetry leads to a passkey prompt', /step_up.*No recent activity/, `${out} ${JSON.stringify(res)}`);
  }

  { // 5. Replay one captured, validly signed request
    let captured;
    page.on('request', (r) => { if (r.url().endsWith('/noxone/telemetry')) captured = { headers: r.headers(), body: r.postData() }; });
    await wait(3500);
    const cookies = await victim.cookies();
    const res = await fetch(`${URL}/noxone/telemetry`, { method: 'POST', headers: { ...captured.headers, cookie: `noxone=${cookies.find((c) => c.name === 'noxone').value}` }, body: captured.body });
    report('Replayed signed request is refused', /409.*replayed/, `${res.status} ${await res.text()}`);
  }

  { // 6. Stolen cookie used from another client
    const sid = (await victim.cookies()).find((c) => c.name === 'noxone').value;
    const res = await fetch(`${URL}/api/account`, { headers: { cookie: `noxone=${sid}` } });
    const first = `${res.status} ${await res.text()}`;
    await wait(3500);
    report('Stolen cookie gets nothing and ends the session', /401.*device key.*session has ended/is, `${first} | victim sees: ${await text(page, 'message')}`);
  }

  { // 7. KNOWN GAP: careful hand-like automation in the user's own browser
    const ctx = await hidden.newContext({ userAgent: plainUA });
    const p = await ctx.newPage();
    await passkeyDevice(p);
    await signUp(p, unique('gap'), true);
    await p.locator('#account').waitFor();
    await handClick(p, '#transfer button');
    await wait(1200);
    console.log(`GAP   Hand-like automation on the user's own device\n      ${await state(p)}`);
    if (process.env.SHOT) await p.screenshot({ path: process.env.SHOT, fullPage: true });
  }
} finally {
  await hidden.close(); await open.close();
}
console.log(`\n${results.filter(Boolean).length} of ${results.length} passed`);
process.exit(results.every(Boolean) ? 0 : 1);
