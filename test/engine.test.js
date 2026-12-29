import assert from 'node:assert/strict';
import test from 'node:test';
import { addTelemetry, latch, newHumanState, readHuman, resetAfterPasskey } from '../src/engines/basic.js';
import { decide } from '../src/policy.js';

const T = 1_000_000;
const person = { pointer: { samples: 60, straightness: 0.93, jitter: 0.2 }, clicks: { mouse: 1, pressMs: 90 }, typing: { keys: 14, dwellMs: 88, flightSd: 60 } };
const bot = { pointer: { samples: 2 }, clicks: { mouse: 3, deadCentre: 3, jumped: 3, pressMs: 1 }, typing: { keys: 20, dwellMs: 1, flightSd: 2 } };
const same = { state: 'confirmed', reasons: [] };
const ask = (h, over = {}) => decide({ human: h, sameUser: same, telemetryAgeMs: 1000, kind: 'sensitive', ...over }).outcome;

test('starts at "no idea", not at "trusted"', () => {
  const h = readHuman(newHumanState(T), T);
  assert.equal(h.score, 0.5);
  assert.equal(h.label, 'unsure');
  assert.equal(ask(h), 'step_up');
});

test('ordinary activity reads as human and passes silently', () => {
  const h = readHuman(addTelemetry(newHumanState(T), person, T), T);
  assert.equal(h.label, 'human');
  assert.equal(ask(h), 'allow');
});

test('scripted activity reads as automated, and reads are paused', () => {
  const h = readHuman(addTelemetry(newHumanState(T), bot, T), T);
  assert.equal(h.label, 'automated');
  assert.equal(ask(h, { kind: 'read' }), 'paused');
});

test('password manager login is neutral', () => {
  const s = addTelemetry(newHumanState(T), { clicks: { mouse: 1, pressMs: 80 }, typing: { autofills: 2 } }, T);
  assert.deepEqual(readHuman(s, T).against, []);
  assert.notEqual(readHuman(s, T).label, 'automated');
});

test('keyboard-only use is neutral', () => {
  const s = addTelemetry(newHumanState(T), { clicks: { keyboard: 6 } }, T);
  assert.equal(readHuman(s, T).score, 0.5);
});

test('one odd signal is never enough to be called automated', () => {
  const s = newHumanState(T);
  for (let i = 0; i < 20; i++) addTelemetry(s, { clicks: { jumped: 2 + i } }, T + i);
  assert.equal(readHuman(s, T + 20).label, 'unsure');
});

test('good behaviour cannot wash away a fact about the browser', () => {
  const s = newHumanState(T);
  latch(s, 'webdriver', 5, 'automation');
  for (let i = 0; i < 50; i++) addTelemetry(s, { ...person, typing: { ...person.typing, flightSd: 60 + i } }, T + i);
  resetAfterPasskey(s, T + 60);
  assert.equal(readHuman(s, T + 60).label, 'automated');
});

test('replaying the same recording is caught', () => {
  const s = newHumanState(T);
  addTelemetry(s, person, T);
  addTelemetry(s, person, T + 3000);
  assert.ok(readHuman(s, T + 3000).against.some((r) => r.includes('exact copy')));
  assert.notEqual(ask(readHuman(s, T + 3000)), 'allow');
});

test('old evidence fades back to "no idea"', () => {
  const s = addTelemetry(newHumanState(T), person, T);
  assert.equal(readHuman(s, T + 30 * 60_000).label, 'unsure');
});

test('silence, doubt about the user, and always-ask actions all need a passkey', () => {
  const h = readHuman(addTelemetry(newHumanState(T), person, T), T);
  assert.equal(ask(h, { telemetryAgeMs: 60_000 }), 'step_up');
  assert.equal(ask(h, { sameUser: { state: 'doubt', reasons: ['x'] } }), 'step_up');
  assert.equal(ask(h, { always: true }), 'step_up');
  assert.equal(ask(h, { always: true, approved: true }), 'allow');
});

test('junk telemetry does not crash or help', () => {
  for (const junk of [undefined, {}, { pointer: { samples: 'x', jitter: NaN } }, { typing: null, clicks: [] }]) {
    assert.equal(readHuman(addTelemetry(newHumanState(T), junk, T), T).label, 'unsure');
  }
});
