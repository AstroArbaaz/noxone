// The basic engine: is a person operating this session? A score from 0 (human)
// to 1 (automated), with reasons. It works on its own, and any engine with the
// same five methods can replace it (see engine-host.js).
//
// The weights are hand-set starting points, not trained values. Run in shadow
// mode on real traffic and tune them before you enforce anything.
import { UnknownSubject } from '../engine-host.js';
import { sanitizeTelemetry } from '../telemetry.js';

const HALF_LIFE_MS = 5 * 60_000; // behaviour evidence goes stale
const RECENT_MS = 2 * 60_000;
const HUMAN_BELOW = 0.35;
const AUTOMATED_ABOVE = 0.75;
const FORGET_MS = 8 * 60 * 60_000; // same as the session cookie

const sigmoid = (x) => 1 / (1 + Math.exp(-x));
const clamp = (x, lo, hi) => Math.min(hi, Math.max(lo, x));

export function newHumanState(now = Date.now()) {
  return {
    behaviour: 0, // log-odds. 0 means "no idea", which is a score of 0.50
    latched: {}, // facts about the browser. These do NOT fade with good behaviour
    recentBot: {}, // signal id -> { at, text }
    recentHuman: {},
    updatedAt: now,
    seenWindows: [],
  };
}

// Positive weight = looks automated. Negative = looks human.
export function behaviourSignals({ pointer: p, clicks: c, typing: k }) {
  const out = [];
  const add = (id, weight, text) => out.push({ id, weight, text });

  if (c.untrusted > 0) add('code-clicks', 2, 'Clicks were created by code');
  if (c.jumped >= 2) add('pointer-jumps', 1.5, 'Pointer jumped straight to its targets');
  if (c.mouse >= 2 && c.deadCentre / c.mouse > 0.8) add('dead-centre', 1.8, 'Every click hit the exact centre');
  if (c.mouse >= 2 && c.pressMs < 12) add('instant-press', 1.4, 'Mouse button was held for almost no time');
  if (p.samples >= 25 && p.straightness > 0.995 && p.jitter < 0.01) add('straight-path', 1.2, 'Pointer moved in perfect lines');
  if (k.keys >= 8 && k.dwellMs < 15) add('instant-keys', 1.8, 'Keys were held for almost no time');
  if (k.keys >= 8 && k.flightSd < 8) add('even-typing', 1.6, 'Typing rhythm was perfectly even');

  if (p.samples >= 25 && p.jitter >= 0.03 && p.straightness < 0.99) add('natural-pointer', -1.1, 'Pointer moved naturally');
  if (k.keys >= 8 && k.dwellMs >= 35 && k.dwellMs <= 300 && k.flightSd >= 25) add('natural-typing', -1.4, 'Typing rhythm looked natural');
  if (c.mouse >= 1 && c.deadCentre === 0 && c.jumped === 0 && c.pressMs >= 35) add('natural-clicks', -0.7, 'Clicks looked natural');
  if (c.touch >= 1 && c.pressMs >= 25) add('natural-taps', -0.7, 'Taps looked natural');

  // Autofill, paste and keyboard-only use are deliberately neutral: password
  // managers and assistive tools must never look like an attack.
  return out;
}

function fade(state, now) {
  state.behaviour *= 0.5 ** (Math.max(0, now - state.updatedAt) / HALF_LIFE_MS);
  state.updatedAt = now;
  for (const bag of [state.recentBot, state.recentHuman])
    for (const id of Object.keys(bag)) if (now - bag[id].at > RECENT_MS) delete bag[id];
}

export function latch(state, id, weight, text) {
  state.latched[id] = { weight, text };
}

export function addTelemetry(state, raw, now = Date.now()) {
  const t = sanitizeTelemetry(raw);
  fade(state, now);

  if (t.environment.webdriver) latch(state, 'webdriver', 5, 'Browser says it is under automation control');
  if (t.environment.softwareGpu) latch(state, 'software-gpu', 0.6, 'No real graphics card, common on cloud machines');

  // A copied recording: real activity never repeats to the last decimal.
  if (t.typing.keys >= 8 || t.pointer.samples >= 25) {
    const print = JSON.stringify([t.pointer, t.clicks, t.typing]);
    if (state.seenWindows.includes(print)) latch(state, 'copied', 3, 'Activity is an exact copy of an earlier recording');
    state.seenWindows = [...state.seenWindows, print].slice(-50);
  }

  const signals = behaviourSignals(t);
  if (signals.length) {
    const sum = signals.reduce((s, x) => s + x.weight, 0);
    state.behaviour = clamp(0.65 * state.behaviour + 0.65 * sum, -2.5, 4);
    for (const s of signals) (s.weight > 0 ? state.recentBot : state.recentHuman)[s.id] = { at: now, text: s.text };
  }
  return state;
}

export function readHuman(state, now = Date.now()) {
  fade(state, now);
  const facts = Object.values(state.latched);
  let score = sigmoid(state.behaviour + facts.reduce((s, f) => s + f.weight, 0));
  const strongFact = facts.some((f) => f.weight >= 3);
  // One odd signal alone is never enough to call someone a bot.
  if (!strongFact && Object.keys(state.recentBot).length < 2) score = Math.min(score, AUTOMATED_ABOVE - 0.01);
  const label = score > AUTOMATED_ABOVE ? 'automated' : score < HUMAN_BELOW ? 'human' : 'unsure';
  return {
    score: Math.round(score * 100) / 100,
    label,
    against: [...facts.map((f) => f.text), ...Object.values(state.recentBot).map((r) => r.text)],
    for: Object.values(state.recentHuman).map((r) => r.text),
  };
}

// A passkey proves presence now, so behaviour starts again from "no idea".
// Facts about the browser stay.
export function resetAfterPasskey(state, now = Date.now()) {
  Object.assign(state, { behaviour: 0, recentBot: {}, recentHuman: {}, updatedAt: now });
}

export function createBasicEngine({ maxSubjects = 50_000 } = {}) {
  const subjects = new Map(); // subject -> { state, usedAt }
  let sweptAt = Date.now();

  const find = (subject) => {
    const entry = subjects.get(subject);
    if (!entry) throw new UnknownSubject();
    entry.usedAt = Date.now();
    return entry.state;
  };

  return {
    open(subject, context) {
      const now = Date.now();
      if (now - sweptAt > 60_000 || subjects.size >= maxSubjects) {
        sweptAt = now;
        for (const [id, e] of subjects) if (now - e.usedAt > FORGET_MS) subjects.delete(id);
      }
      if (subjects.has(subject)) return;
      if (subjects.size >= maxSubjects) {
        const oldest = subjects.keys().next().value;
        if (oldest !== undefined) subjects.delete(oldest);
      }
      const state = newHumanState(now);
      const ua = String(context?.ua ?? ''), os = String(context?.platform ?? '').replaceAll('"', '');
      if (/headless/i.test(ua)) latch(state, 'headless', 5, 'Browser identifies itself as headless');
      if ((/Windows/.test(ua) && os && os !== 'Windows') || (/Mac OS X/.test(ua) && os && os !== 'macOS' && os !== 'iOS'))
        latch(state, 'os-mismatch', 1.5, 'Browser gives two different operating systems');
      subjects.set(subject, { state, usedAt: now });
    },
    observe: (subject, telemetry) => readHuman(addTelemetry(find(subject), telemetry)),
    read: (subject) => readHuman(find(subject)),
    confirmed(subject) {
      const state = find(subject);
      resetAfterPasskey(state);
      return readHuman(state);
    },
    close(subject) { subjects.delete(subject); },
  };
}
