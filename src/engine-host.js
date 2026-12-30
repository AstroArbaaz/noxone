// Sits between the app and whichever engine is plugged in, and makes sure a
// slow, broken or missing engine can never make a session look MORE trusted:
//   - no usable answer        -> "unsure", so sensitive actions need a passkey
//   - was already "automated" -> stays automated until a passkey or a new answer
//
// An engine is an object with five methods. Each may be async, and gets an
// AbortSignal as its last argument:
//   open(subject, context)       a new session. Must be safe to call twice
//   observe(subject, telemetry)  -> reading
//   read(subject)                -> reading
//   confirmed(subject)           -> reading, after a passkey proved presence
//   close(subject)               the session is over
// reading: { score: 0..1, label: 'human'|'unsure'|'automated', against: [], for: [] }
// An engine that does not know a subject (for example after a restart) throws
// UnknownSubject, and the host opens it again.
import crypto from 'node:crypto';
import { sanitizeContext, sanitizeTelemetry } from './telemetry.js';

export class UnknownSubject extends Error {}

const UNAVAILABLE = 'Activity checks are unavailable right now';
const LABELS = ['human', 'unsure', 'automated'];

function checkReading(r) {
  if (!r || !Number.isFinite(r.score) || r.score < 0 || r.score > 1 || !LABELS.includes(r.label)) throw new Error('Engine gave an invalid reading');
  const texts = (a) => (Array.isArray(a) ? a.slice(0, 20).map((t) => String(t).slice(0, 200)) : []);
  return { score: r.score, label: r.label, against: texts(r.against), for: texts(r.for), available: true };
}

export function createEngineHost(engine, { timeoutMs = 300, tripAfter = 3, retryMs = 5000, log = console.warn } = {}) {
  let failures = 0, downUntil = 0;

  async function call(method, ...args) {
    const abort = new AbortController();
    let timer;
    const timeout = new Promise((_, reject) => {
      timer = setTimeout(() => { reject(new Error(`Engine took longer than ${timeoutMs} ms`)); abort.abort(); }, timeoutMs);
    });
    try {
      const work = Promise.resolve().then(() => engine[method](...args, abort.signal));
      // Prevent unhandled rejection if the engine rejects after timeout wins.
      work.catch(() => {});
      return await Promise.race([work, timeout]);
    } finally { clearTimeout(timer); }
  }

  function failed(err) {
    if (err?.noTrip) {
      log(`[engine] ${err.message}. Sensitive actions need a passkey until resolved.`);
      return;
    }
    failures++;
    // After repeated failures stop calling for a while, so an outage does not
    // add a timeout to every request.
    if (failures >= tripAfter) downUntil = Date.now() + retryMs;
    if (failures === 1 || failures === tripAfter) log(`[engine] ${err.message}. Sensitive actions need a passkey until it recovers.`);
  }

  class Subject {
    // A random id: the engine never learns the username or the session id.
    id = crypto.randomUUID();
    lastTelemetryAt = 0;
    #opened = false;
    #confirmPending = false;
    #last = null;
    #queue = Promise.resolve();
    #context;

    constructor(context) { this.#context = sanitizeContext(context); }

    // One call at a time per session, so a late answer cannot undo a newer one.
    #run(job) { return (this.#queue = this.#queue.then(job)); }

    async #ask(method, ...args) {
      if (Date.now() < downUntil) return this.#fallback();
      try {
        let raw;
        try { raw = await this.#deliver(method, args); } catch (err) {
          if (!(err instanceof UnknownSubject)) throw err;
          this.#opened = false;
          raw = await this.#deliver(method, args);
        }
        this.#last = checkReading(raw);
        if (method === 'observe') this.lastTelemetryAt = Date.now();
        if (failures) log('[engine] Working again.');
        failures = 0;
        return this.#last;
      } catch (err) {
        failed(err);
        return this.#fallback();
      }
    }

    async #deliver(method, args) {
      if (!this.#opened) { await call('open', this.id, this.#context); this.#opened = true; }
      // A passkey confirmed during an outage still has to reach the engine.
      if (this.#confirmPending) {
        const reading = await call('confirmed', this.id);
        this.#confirmPending = false;
        if (method === 'confirmed') return reading;
      }
      return call(method, this.id, ...args);
    }

    #fallback() {
      if (this.#last?.label === 'automated') return { ...this.#last, available: false };
      return { score: 0.5, label: 'unsure', against: [UNAVAILABLE], for: [], available: false };
    }

    observe(telemetry) { return this.#run(() => this.#ask('observe', sanitizeTelemetry(telemetry))); }
    read() { return this.#run(() => this.#ask('read')); }
    confirmed() {
      return this.#run(() => { this.#confirmPending = true; this.#last = null; return this.#ask('confirmed'); });
    }
    close() {
      return this.#run(async () => {
        if (this.#opened && Date.now() >= downUntil) await call('close', this.id).catch(() => {});
      });
    }
  }

  return { subject: (context) => new Subject(context) };
}
