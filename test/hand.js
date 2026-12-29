// Browser helpers: hand-like input, and a passkey device for tests.
export const wait = (ms) => new Promise((r) => setTimeout(r, ms));
const rand = (a, b) => a + Math.random() * (b - a);

// A test passkey device. `present` is whether its owner approves the prompt.
export async function passkeyDevice(page) {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', { options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true } });
  return { present: (yes) => cdp.send('WebAuthn.setUserVerified', { authenticatorId, isUserVerified: yes }) };
}

// Hand-like input: curved, uneven movement and typing.
const positions = new WeakMap(); // each page has its own pointer
export async function handMove(page, x, y) {
  const n = 28, bend = rand(-50, 50), from = positions.get(page) ?? { x: 300, y: 300 };
  for (let i = 1; i <= n; i++) {
    const t = i / n, e = t * t * (3 - 2 * t);
    await page.mouse.move(from.x + (x - from.x) * e + Math.sin(Math.PI * t) * bend + rand(-1.5, 1.5), from.y + (y - from.y) * e + rand(-1.5, 1.5));
    await wait(rand(6, 18));
  }
  positions.set(page, { x, y });
}
export async function handClick(page, sel) {
  const b = await page.locator(sel).boundingBox();
  await handMove(page, b.x + b.width * rand(0.25, 0.42), b.y + b.height * rand(0.25, 0.4));
  await page.mouse.down(); await wait(rand(60, 130)); await page.mouse.up();
}
export async function handType(page, sel, value) {
  await handClick(page, sel);
  for (const ch of value) { await page.keyboard.down(ch); await wait(rand(50, 120)); await page.keyboard.up(ch); await wait(rand(20, 190)); }
}
