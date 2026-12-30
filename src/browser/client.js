import { startAuthentication, startRegistration } from './webauthn.js';

// NoxOne browser SDK. See docs/BROWSER.md. Two jobs:
//   1. Sign every request with a key that cannot leave this browser, so a
//      copied session cookie is useless anywhere else.
//   2. Summarise how the page is being used. It never stores or sends which
//      keys were pressed, field contents, or cursor positions.

const enc = new TextEncoder();
const b64u = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
const median = (a) => (a.length ? [...a].sort((x, y) => x - y)[Math.floor(a.length / 2)] : 0);
const sd = (a) => {
  if (a.length < 2) return 0;
  const m = a.reduce((s, x) => s + x, 0) / a.length;
  return Math.sqrt(a.reduce((s, x) => s + (x - m) ** 2, 0) / a.length);
};

// ---------- device key ----------
function db(mode, fn) {
  return new Promise((resolve, reject) => {
    const open = indexedDB.open('noxone', 1);
    open.onupgradeneeded = () => open.result.createObjectStore('keys');
    open.onerror = () => reject(open.error);
    open.onsuccess = () => {
      const tx = open.result.transaction('keys', mode);
      const req = fn(tx.objectStore('keys'));
      tx.oncomplete = () => { open.result.close(); resolve(req.result); };
      tx.onerror = () => reject(tx.error);
    };
  });
}

async function deviceKey() {
  const saved = await db('readonly', (s) => s.get('device'));
  if (saved) return saved;
  // extractable: false. Scripts can use the private key but never read it.
  const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  await db('readwrite', (s) => s.put(pair, 'device'));
  return pair;
}

// ---------- activity summary ----------
class Activity {
  constructor(signal) {
    this.reset();
    this.down = new Map();
    this.last = null;
    this.trail = [];
    this.pressAt = 0;
    const on = (type, fn) => addEventListener(type, fn, { capture: true, passive: true, signal });
    on('pointermove', (e) => this.move(e));
    on('pointerdown', () => { this.pressAt = performance.now(); });
    on('pointerup', () => { if (this.pressAt) this.press.push(performance.now() - this.pressAt); this.pressAt = 0; });
    on('click', (e) => this.click(e));
    on('keydown', (e) => this.key(e));
    on('keyup', (e) => {
      const t = this.down.get(e.code);
      if (t !== undefined) this.dwell.push(performance.now() - t);
      this.down.delete(e.code);
    });
    on('input', (e) => {
      if (e.inputType === 'insertFromPaste') this.pastes++;
      else if (!e.isTrusted || !e.inputType || e.inputType === 'insertReplacementText') this.autofills++;
    });
    // Leaving and re-entering the window is not a "jump".
    document.documentElement.addEventListener('pointerleave', () => { this.last = null; this.trail = []; }, { signal });
  }

  reset() {
    Object.assign(this, {
      samples: 0, path: 0, chord: 0, turns: [], stroke: [], press: [], dwell: [], flight: [], keys: 0, lastKey: 0,
      mouse: 0, touch: 0, keyboard: 0, deadCentre: 0, jumped: 0, untrusted: 0, pastes: 0, autofills: 0,
    });
  }

  move(e) {
    if (!e.isTrusted || e.pointerType !== 'mouse') return;
    const now = performance.now();
    const p = { x: e.clientX, y: e.clientY, t: now };
    const step = this.last ? Math.hypot(p.x - this.last.x, p.y - this.last.y) : 0;
    this.trail = [...this.trail.filter((m) => now - m.t < 600), { t: now, step }];
    if (this.last && now - this.last.t > 250) this.endStroke();
    if (!this.last || step > 1) { this.stroke.push(p); this.samples++; }
    this.last = p;
  }

  // A stroke is one continuous movement. Keep its shape, drop its positions.
  endStroke() {
    const s = this.stroke;
    this.stroke = [];
    if (s.length < 5) return;
    for (let i = 1; i < s.length; i++) this.path += Math.hypot(s[i].x - s[i - 1].x, s[i].y - s[i - 1].y);
    this.chord += Math.hypot(s.at(-1).x - s[0].x, s.at(-1).y - s[0].y);
    for (let i = 2; i < s.length; i++) {
      const a = Math.atan2(s[i].y - s[i - 1].y, s[i].x - s[i - 1].x) - Math.atan2(s[i - 1].y - s[i - 2].y, s[i - 1].x - s[i - 2].x);
      this.turns.push(Math.abs(Math.atan2(Math.sin(a), Math.cos(a))));
    }
  }

  click(e) {
    if (!e.isTrusted) { this.untrusted++; return; }
    if (e.detail === 0 || e.pointerType === '') { this.keyboard++; return; } // Enter, Space, screen readers
    if (e.pointerType !== 'mouse') { this.touch++; return; }
    this.mouse++;
    const target = e.target.closest?.('button, a, input') ?? e.target;
    const r = target.getBoundingClientRect();
    if (Math.abs(e.clientX - (r.x + r.width / 2)) <= 1 && Math.abs(e.clientY - (r.y + r.height / 2)) <= 1) this.deadCentre++;
    const now = performance.now();
    const recent = this.trail.filter((m) => now - m.t < 600);
    if (recent.length < 3 && recent.some((m) => m.step > 60)) this.jumped++;
  }

  key(e) {
    if (!e.isTrusted || e.repeat || !e.key || e.key.length !== 1 || e.ctrlKey || e.metaKey) return;
    const now = performance.now();
    this.keys++;
    if (this.lastKey && now - this.lastKey < 1500) this.flight.push(now - this.lastKey);
    this.lastKey = now;
    this.down.set(e.code, now); // held only until key-up, to time it
  }

  take() {
    this.endStroke();
    const round = (x) => Math.round(x * 1000) / 1000;
    const out = {
      pointer: { samples: this.samples, straightness: this.path ? round(this.chord / this.path) : 0, jitter: round(this.turns.length ? this.turns.reduce((a, b) => a + b, 0) / this.turns.length : 0) },
      clicks: { mouse: this.mouse, touch: this.touch, keyboard: this.keyboard, deadCentre: this.deadCentre, jumped: this.jumped, untrusted: this.untrusted, pressMs: round(median(this.press)) },
      typing: { keys: this.keys, dwellMs: round(median(this.dwell)), flightSd: round(sd(this.flight)), autofills: this.autofills, pastes: this.pastes },
      environment: environment(),
    };
    this.reset();
    return out;
  }
}

let env;
function environment() {
  if (env) return env;
  let gpu = '';
  try {
    const gl = document.createElement('canvas').getContext('webgl');
    const info = gl?.getExtension('WEBGL_debug_renderer_info');
    gpu = info ? gl.getParameter(info.UNMASKED_RENDERER_WEBGL) : '';
    gl?.getExtension('WEBGL_lose_context')?.loseContext();
  } catch { /* no WebGL: say nothing rather than guess */ }
  env = { webdriver: navigator.webdriver === true, softwareGpu: /swiftshader|llvmpipe|software/i.test(gpu) };
  return env;
}

// ---------- SDK ----------
const BASE = '/noxone';

export class NoxOne extends EventTarget {
  // onConfirm({ why, paused, confirm }) is optional. Use it to explain what is
  // happening, then return confirm(), which shows the passkey prompt.
  static async start({ onConfirm = ({ confirm }) => confirm(), intervalMs = 3000 } = {}) {
    const s = new NoxOne();
    s.onConfirm = onConfirm;
    s.pair = await deviceKey();
    s.listening = new AbortController();
    s.activity = new Activity(s.listening.signal);
    s.failedRenewals = 0;
    await s.hello();
    s.timer = setInterval(() => { if (!document.hidden) s.flush().catch(() => {}); }, intervalMs);
    return s;
  }

  // Stops watching and reporting.
  stop() {
    clearInterval(this.timer);
    this.listening.abort();
  }

  async hello() {
    const { kty, crv, x, y } = await crypto.subtle.exportKey('jwk', this.pair.publicKey);
    const res = await fetch(`${BASE}/hello`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ jwk: { kty, crv, x, y } }) });
    if (!res.ok) throw new Error('Could not start a session');
    const hello = await res.json();
    this.challenge = hello.challenge;
    this.loggedIn = hello.loggedIn;
  }

  // The session is gone. Start a new signed-out one so the user can sign in
  // without reloading. Give up if new sessions do not stick (cookies blocked).
  async renew() {
    if (this.renewing) return this.renewing;
    this.renewing = (async () => {
      let recovered = false;
      if (this.failedRenewals++ < 2) recovered = await this.hello().then(() => true, () => false);
      if (!recovered) this.stop();
      this.dispatchEvent(new CustomEvent('ended', { detail: { recovered, loggedIn: recovered && this.loggedIn } }));
    })().finally(() => { this.renewing = null; });
    return this.renewing;
  }

  // Sends one signed request. No activity report, no passkey prompt.
  async signed(method, url, body) {
    method = method.toUpperCase();
    const target = new URL(url, location.origin);
    if (target.origin !== location.origin) throw new Error('NoxOne only signs requests to its own site');
    const path = target.pathname + target.search;
    const noBody = method === 'GET' || method === 'HEAD';
    const text = body === undefined || noBody ? '' : JSON.stringify(body);
    const send = async () => {
      const id = crypto.randomUUID();
      const hash = b64u(await crypto.subtle.digest('SHA-256', enc.encode(text)));
      const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, this.pair.privateKey, enc.encode([method, path, this.challenge, id, hash].join('\n')));
      const headers = { 'x-challenge': this.challenge, 'x-request-id': id, 'x-proof': b64u(sig) };
      if (!noBody) headers['content-type'] = 'application/json';
      const res = await fetch(path, { method, headers, body: noBody ? undefined : text });
      this.challenge = res.headers.get('x-next-challenge') ?? this.challenge;
      return { ok: res.ok, status: res.status, data: (await res.json().catch(() => null)) ?? {} };
    };
    let out = await send();
    if (out.data.code === 'stale_challenge') out = await send();
    if (out.data.code === 'session_ended') await this.renew();
    else this.failedRenewals = 0;
    return out;
  }

  // Report current activity.
  async flush() {
    const out = await this.signed('POST', `${BASE}/telemetry`, this.activity.take());
    if (out.ok && out.data.human) this.dispatchEvent(new CustomEvent('status', { detail: out.data })); // debug mode only
    return out;
  }

  // Use this for app requests. It reports activity first, and asks for the
  // passkey if the server wants one, then retries once.
  async request(method, path, body) {
    await this.flush().catch(() => {}); // a blocked report leads to a passkey, not an error
    const out = await this.signed(method, path, body);
    const { code, why, ticket } = out.data;
    if (out.status !== 403 || !ticket || (code !== 'step_up' && code !== 'paused')) return out;
    const result = await this.onConfirm({ why, paused: code === 'paused', confirm: () => this.confirm(ticket) });
    if (result?.ok) return this.signed(method, path, body);
    out.data.confirm = result?.code ?? 'cancelled';
    return out;
  }

  // Both return { ok, code, why }.
  async confirm(ticket) {
    const options = await this.signed('POST', `${BASE}/passkey/confirm/options`, { ticket });
    if (!options.ok) return { ok: false, code: options.data.code, why: options.data.why };
    let response;
    try { response = await startAuthentication({ optionsJSON: options.data }); } catch { return { ok: false, code: 'cancelled', why: 'Not confirmed.' }; }
    const out = await this.signed('POST', `${BASE}/passkey/confirm/verify`, { ticket, response });
    return { ok: out.ok, code: out.data.code, why: out.data.why };
  }

  async addPasskey() {
    const options = await this.signed('POST', `${BASE}/passkey/add/options`, {});
    if (!options.ok) return { ok: false, code: options.data.code, why: options.data.why };
    let response;
    try { response = await startRegistration({ optionsJSON: options.data }); } catch { return { ok: false, code: 'cancelled', why: 'No passkey was added.' }; }
    const out = await this.signed('POST', `${BASE}/passkey/add/verify`, response);
    return { ok: out.ok, code: out.data.code, why: out.data.why };
  }
}
