// NoxOne server SDK for Express. See docs/SDK.md.
import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';
import {
  generateAuthenticationOptions, generateRegistrationOptions,
  verifyAuthenticationResponse, verifyRegistrationResponse,
} from '@simplewebauthn/server';
import { createEngineHost } from './engine-host.js';
import { createBasicEngine } from './engines/basic.js';
import { createRemoteEngine } from './engines/remote.js';
import { memoryStore } from './memory-store.js';
import { decide } from './policy.js';
import { sanitizeTelemetry } from './telemetry.js';

export { memoryStore };

const BASE = '/noxone';
const CHALLENGE_MS = 2 * 60_000;
const TICKET_MS = 2 * 60_000;
const RESUME_MS = 5 * 60_000;
const ADD_PASSKEY_MS = 5 * 60_000;
const SESSION_MS = 8 * 60 * 60_000;
const SIGNED_OUT_IDLE_MS = 30 * 60_000;
const HISTORY = 200; // activity entries kept per user
const MAX_USED_IDS = 2000;
const MAX_TICKETS = 50;
const here = path.dirname(fileURLToPath(import.meta.url));

const sha = (x) => crypto.createHash('sha256').update(x).digest('base64url');
const equal = (a, b) => a.length === b.length && crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));
const deviceId = ({ x, y }) => sha(JSON.stringify([x, y]));

export function createNoxOne({ origin, name = 'NoxOne', store = memoryStore(), engine, mode = 'enforce', bodyLimit = '100kb', debug = false, maxSessions = 50_000 } = {}) {
  const site = new URL(origin);
  const secure = site.protocol === 'https:';
  if (!secure && site.hostname !== 'localhost') throw new Error('NoxOne: origin must use https, except on localhost');
  if (!['enforce', 'shadow'].includes(mode)) throw new Error("NoxOne: mode must be 'enforce' or 'shadow'");

  const shadow = mode === 'shadow';
  const secret = crypto.randomBytes(32);
  const sessions = new Map(); // sid -> session. In memory: one server process only
  const history = new Map(); // user id -> activity entries, newest first
  const listeners = new Set();
  const bound = new WeakMap(); // request -> session
  const bodyHash = new WeakMap(); // request -> hash of the exact bytes received
  const engines = createEngineHost(!engine ? createBasicEngine() : engine.url ? createRemoteEngine(engine) : engine);

  // ---------- activity ----------
  function note(s, type, text, tone = 'info', extra = {}) {
    const entry = { at: Date.now(), type, text, tone, sessionId: s.id, userId: s.user?.id ?? null, ...extra };
    s.log = [entry, ...s.log].slice(0, 12);
    if (s.user) {
      const key = String(s.user.id);
      history.set(key, [entry, ...(history.get(key) ?? [])].slice(0, HISTORY));
    }
    // A broken listener must not break the request.
    for (const fn of listeners) Promise.resolve().then(() => fn({ ...entry })).catch((err) => console.error('[noxone] activity listener failed:', err));
  }

  // ---------- sessions and request proofs ----------
  const mac = (x) => crypto.createHmac('sha256', secret).update(x).digest('base64url');
  const newChallenge = (sid) => { const t = Date.now(); return `${t}.${mac(`${sid}|${t}`)}`; };
  // __Host- makes browsers insist on Secure, Path=/ and no Domain.
  const cookieName = secure ? '__Host-noxone' : 'noxone';
  const cookiePattern = new RegExp(`(?:^|; )${cookieName}=([\\w-]+)`);

  function challengeState(sid, value) {
    const [t, tag] = String(value ?? '').split('.');
    if (!tag || !equal(tag, mac(`${sid}|${t}`))) return 'bad';
    return Date.now() - Number(t) > CHALLENGE_MS ? 'stale' : 'ok';
  }

  const contextOf = (req) => ({ ua: req.headers['user-agent'] ?? '', platform: req.headers['sec-ch-ua-platform'] ?? '' });
  const expired = (s, now) => now - s.startedAt > SESSION_MS || (!s.user && now - s.seenAt > SIGNED_OUT_IDLE_MS);

  function dropSession(s) {
    sessions.delete(s.sid);
    s.engine.close(); // runs in the background and never throws
  }

  function findSession(req) {
    const s = sessions.get(cookiePattern.exec(req.headers.cookie ?? '')?.[1]);
    if (s && expired(s, Date.now())) { dropSession(s); return undefined; }
    return s;
  }

  let sweptAt = Date.now();
  function createSession(res, { jwk, engine: subject, context, user = null, log = [] }) {
    const now = Date.now();
    if (now - sweptAt > 60_000 || sessions.size >= maxSessions) {
      sweptAt = now;
      for (const old of sessions.values()) if (expired(old, now)) dropSession(old);
    }
    if (sessions.size >= maxSessions) {
      // Drop the oldest signed-out session first; if none, drop the oldest session.
      let victim;
      for (const old of sessions.values()) {
        if (!old.user) { victim = old; break; }
        if (!victim) victim = old;
      }
      if (victim) dropSession(victim);
    }
    const sid = crypto.randomBytes(24).toString('base64url');
    const s = {
      sid, id: crypto.randomUUID(), jwk, device: deviceId(jwk), engine: subject, context, seen: context, user, log,
      key: crypto.createPublicKey({ key: jwk, format: 'jwk' }), startedAt: now, seenAt: now, lastWindow: null,
      doubts: {}, tickets: new Map(), usedIds: new Map(), verifiedAt: 0, resumeUntil: 0,
    };
    sessions.set(sid, s);
    res.append('Set-Cookie', `${cookieName}=${sid}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${SESSION_MS / 1000}${secure ? '; Secure' : ''}`);
    return s;
  }

  function bind(req, s) {
    bound.set(req, s);
    req.nox = { user: s.user, sessionId: s.id };
  }

  function sessionOf(req) {
    const s = bound.get(req);
    if (!s) throw new Error('NoxOne: put nox.protect() in front of this route');
    return s;
  }

  // Reasons help attackers practise, so the browser only gets them in debug.
  const say = (why, plain) => (debug ? why : plain);
  const ended = (res, why = 'No active session') => res.status(401).json({ code: 'session_ended', why: say(why, 'Your session has ended.') });

  const readBody = express.raw({ type: () => true, limit: bodyLimit });

  function verifyRequest(req, res, next) {
    if (bound.has(req)) return next();
    const hasBody = req.headers['transfer-encoding'] !== undefined || Number(req.headers['content-length']) > 0;
    if (hasBody && !Buffer.isBuffer(req.body)) throw new Error('NoxOne: put nox.protect() before express.json() and other body parsers');
    const raw = Buffer.isBuffer(req.body) ? req.body : Buffer.alloc(0);

    const s = findSession(req);
    if (!s) return ended(res);
    const state = challengeState(s.sid, req.headers['x-challenge']);
    const id = String(req.headers['x-request-id'] ?? '');
    const signed = [req.method, req.originalUrl, req.headers['x-challenge'], id, sha(raw)].join('\n');
    const proof = Buffer.from(String(req.headers['x-proof'] ?? ''), 'base64url');
    const signedByDevice = id.length >= 16 && id.length <= 64 && proof.length === 64
      && crypto.verify('sha256', Buffer.from(signed), { key: s.key, dsaEncoding: 'ieee-p1363' }, proof);
    // Right key, wrong challenge: another tab logged in and moved the shared cookie
    // to a new session. Nothing runs; the browser must sign again.
    if (state === 'stale' || (state === 'bad' && signedByDevice)) {
      res.setHeader('x-next-challenge', newChallenge(s.sid));
      return res.status(401).json({ code: 'stale_challenge' });
    }
    if (!signedByDevice) {
      const why = 'Session cookie used without the device key';
      dropSession(s);
      note(s, 'alert', why, 'warn');
      return ended(res, why);
    }

    const now = Date.now();
    for (const [k, t] of s.usedIds) if (now - t > CHALLENGE_MS) s.usedIds.delete(k);
    if (s.usedIds.has(id)) return res.status(409).json({ code: 'replayed' });
    if (s.usedIds.size >= MAX_USED_IDS) return res.status(429).json({ code: 'too_many_requests', why: 'Too many requests.' });
    s.usedIds.set(id, now);
    s.seenAt = now;

    if (/\bjson\b/i.test(req.headers['content-type'] ?? '')) {
      try { req.body = raw.length ? JSON.parse(raw.toString('utf8')) : undefined; } catch { return res.status(400).json({ code: 'bad_json' }); }
    }

    const seen = contextOf(req);
    if (s.user && (seen.ua !== s.context.ua || seen.platform !== s.context.platform) && !s.doubts.context) {
      s.doubts.context = 'Browser details changed during the session';
      note(s, 'doubt', s.doubts.context, 'warn');
    }
    s.seen = seen;
    bodyHash.set(req, sha(raw));
    req.rawBody = raw;
    bind(req, s);
    res.setHeader('x-next-challenge', newChallenge(s.sid));
    next();
  }

  const protect = () => [(req, res, next) => (bound.has(req) ? next() : readBody(req, res, next)), verifyRequest];

  // ---------- decisions ----------
  function statusOf(s, human) {
    const reasons = Object.values(s.doubts);
    return {
      human,
      sameUser: { state: s.user ? (reasons.length ? 'doubt' : 'confirmed') : 'none', reasons },
      telemetryAgeMs: Date.now() - s.engine.lastTelemetryAt,
    };
  }

  function guard(kind, { always = false } = {}) {
    if (!['read', 'sensitive'].includes(kind)) throw new Error("NoxOne: guard needs 'read' or 'sensitive'");
    if (always && kind === 'read') throw new Error("NoxOne: { always: true } only works with 'sensitive'");
    return async (req, res, next) => {
      const s = sessionOf(req);
      if (!s.user) return res.status(401).json({ code: 'login_required', why: 'Sign in first.' });
      const human = await s.engine.read();
      // The session may have ended while the engine was answering.
      if (sessions.get(s.sid) !== s) return ended(res);
      const now = Date.now();
      const target = `${req.method} ${req.originalUrl} ${bodyHash.get(req)}`;
      let approved = false;
      for (const [id, t] of s.tickets) {
        if (now > t.expires) s.tickets.delete(id);
        else if (kind === 'sensitive' && t.verified && t.target === target) { approved = true; s.tickets.delete(id); break; }
      }
      if (kind === 'read' && now < s.resumeUntil) approved = true;

      const verdict = decide({ ...statusOf(s, human), kind, always, approved });
      const extra = { method: req.method, path: req.originalUrl.split('?')[0] };
      if (verdict.outcome === 'allow') {
        // Wait for the route: passing the checks does not mean the action happened.
        if (kind === 'sensitive') res.once('finish', () => {
          if (res.statusCode < 400) note(s, 'allowed', `Allowed ${extra.path}. ${verdict.why}`, 'good', extra);
          else note(s, 'rejected', `Not completed ${extra.path}. Passed the checks, but the app rejected the request`, 'warn', extra);
        });
        return next();
      }
      note(s, shadow ? 'would_stop' : 'stopped', `${shadow ? 'Shadow mode, would have stopped' : 'Stopped'} ${extra.path}. ${verdict.why}`, 'warn', extra);
      if (shadow) return next();
      const ticket = crypto.randomUUID();
      if (s.tickets.size >= MAX_TICKETS) {
        const oldest = s.tickets.keys().next().value;
        if (oldest !== undefined) s.tickets.delete(oldest);
      }
      // The passkey approves this exact request, not "anything for a while".
      s.tickets.set(ticket, { target: verdict.outcome === 'paused' ? 'resume' : target, expires: now + TICKET_MS, verified: false });
      res.status(403).json({ code: verdict.outcome, why: say(verdict.why, "We need to check it's you"), ticket });
    };
  }

  // ---------- login ----------
  // Call after YOUR code has checked who the user is.
  async function login(req, res, user, { trusted = false } = {}) {
    if (user?.id === undefined || user.id === null) throw new Error('NoxOne: login needs a user with an id');
    const old = sessionOf(req);
    if (trusted) await store.rememberDevice(user.id, old.device);
    const known = trusted || await store.isKnownDevice(user.id, old.device);
    if (sessions.get(old.sid) !== old) throw Object.assign(new Error('NoxOne: the session ended during login'), { status: 409 });
    // New id at login, same device key. Keep pre-login telemetry for the same
    // user, but start a fresh engine subject if switching accounts in one browser
    // so one user's latched flags never bleed onto another.
    sessions.delete(old.sid);
    const switchingUser = old.user && String(old.user.id) !== String(user.id);
    const subject = switchingUser ? engines.subject(old.seen) : old.engine;
    if (switchingUser) old.engine.close();
    const s = createSession(res, { jwk: old.jwk, engine: subject, context: old.seen, user: { id: user.id, name: String(user.name ?? user.id) }, log: switchingUser ? [] : old.log });
    s.verifiedAt = Date.now();
    s.lastWindow = switchingUser ? null : old.lastWindow;
    if (!known) s.doubts.device = 'First time on this device';
    bind(req, s);
    res.setHeader('x-next-challenge', newChallenge(s.sid));
    note(s, 'login', known ? 'Signed in' : 'Signed in on a new device');
  }

  // Call after confirming the user another way, such as an emailed code.
  async function trust(req) {
    const s = sessionOf(req);
    if (!s.user) throw new Error('NoxOne: trust needs a signed-in user');
    await store.rememberDevice(s.user.id, s.device);
    s.doubts = {};
    s.context = s.seen;
    s.verifiedAt = Date.now();
    note(s, 'trusted', 'Confirmed by the app', 'good');
  }

  function logout(req, res) {
    const s = sessionOf(req);
    dropSession(s);
    res?.append('Set-Cookie', `${cookieName}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0${secure ? '; Secure' : ''}`);
    note(s, 'logout', 'Signed out');
  }

  // ---------- what developers can look up ----------
  async function snapshot(s) {
    const human = await s.engine.read();
    const { sameUser } = statusOf(s, human);
    return {
      id: s.id,
      userId: s.user?.id ?? null,
      startedAt: s.startedAt,
      lastSeenAt: s.seenAt,
      looks: human.label,
      score: human.score,
      reasons: { against: [...human.against], for: [...human.for] },
      engineAvailable: human.available,
      sameUser,
      device: { id: s.device, userAgent: s.seen.ua, platform: s.seen.platform.replaceAll('"', '') },
      input: s.lastWindow && structuredClone(s.lastWindow),
      log: s.log.map((e) => ({ ...e })),
    };
  }

  const inspect = (req) => snapshot(sessionOf(req));
  const listSessions = (userId) => {
    const now = Date.now();
    return Promise.all([...sessions.values()].filter((s) => s.user && String(s.user.id) === String(userId) && !expired(s, now)).map(snapshot));
  };
  const activity = (userId, { limit = 50 } = {}) => (history.get(String(userId)) ?? []).slice(0, limit).map((e) => ({ ...e }));
  function endSession(id) {
    const s = [...sessions.values()].find((x) => x.id === id);
    if (!s) return false;
    dropSession(s);
    note(s, 'ended', 'Ended by the app', 'warn');
    return true;
  }
  function onActivity(fn) {
    listeners.add(fn);
    return () => listeners.delete(fn);
  }

  // ---------- NoxOne's own endpoints ----------
  function routes() {
    const r = express.Router();
    r.get(`${BASE}/client.js`, (_req, res) => res.sendFile('client.js', { root: path.join(here, 'browser') }));
    r.get(`${BASE}/webauthn.js`, (_req, res) => res.type('js').send("export { startAuthentication, startRegistration } from './webauthn/index.js';\n"));
    r.use(`${BASE}/webauthn`, express.static(path.dirname(fileURLToPath(import.meta.resolve('@simplewebauthn/browser')))));

    r.post(`${BASE}/hello`, express.json({ limit: '2kb' }), (req, res) => {
      const { x, y } = req.body?.jwk ?? {};
      const jwk = { kty: 'EC', crv: 'P-256', x, y };
      try { crypto.createPublicKey({ key: jwk, format: 'jwk' }); } catch { return res.status(400).json({ code: 'bad_key' }); }
      const old = findSession(req);
      if (old && old.device === deviceId(jwk)) return res.json({ challenge: newChallenge(old.sid), loggedIn: !!old.user });
      if (old) { // right cookie, wrong device
        dropSession(old);
        if (old.user) note(old, 'alert', 'Session cookie appeared in a different browser', 'warn');
      }
      const context = contextOf(req);
      const s = createSession(res, { jwk, engine: engines.subject(context), context });
      res.json({ challenge: newChallenge(s.sid), loggedIn: false });
    });

    r.use(BASE, ...protect());

    r.post(`${BASE}/telemetry`, async (req, res) => {
      const s = sessionOf(req);
      const input = sanitizeTelemetry(req.body);
      const { pointer: p, clicks: c, typing: k } = input;
      if (p.samples || c.mouse || c.touch || c.keyboard || c.untrusted || k.keys || k.autofills || k.pastes) s.lastWindow = { at: Date.now(), ...input };
      const human = await s.engine.observe(input);
      res.json(debug ? { ...statusOf(s, human), log: s.log, shadow } : { ok: true });
    });

    r.post(`${BASE}/passkey/add/options`, async (req, res) => {
      const s = sessionOf(req);
      if (!s.user) return res.status(401).json({ code: 'login_required', why: 'Sign in first.' });
      // Only the first passkey, and only just after a login we trust.
      // Otherwise a stolen password could be turned into a permanent passkey.
      const existing = await store.getPasskeys(s.user.id);
      if (existing.length || Date.now() - s.verifiedAt > ADD_PASSKEY_MS || Object.keys(s.doubts).length) return res.status(403).json({ code: 'not_allowed', why: 'Sign in again on your usual device to add a passkey.' });
      const options = await generateRegistrationOptions({
        rpName: name, rpID: site.hostname, userName: s.user.name,
        authenticatorSelection: { residentKey: 'preferred', userVerification: 'required' },
      });
      s.addChallenge = options.challenge;
      res.json(options);
    });

    r.post(`${BASE}/passkey/add/verify`, async (req, res) => {
      const s = sessionOf(req);
      const expected = s.addChallenge;
      delete s.addChallenge;
      if (!s.user || !expected || (await store.getPasskeys(s.user.id)).length) return res.status(403).json({ code: 'not_allowed', why: 'The passkey could not be added.' });
      let out;
      try {
        out = await verifyRegistrationResponse({ response: req.body, expectedChallenge: expected, expectedOrigin: site.origin, expectedRPID: site.hostname, requireUserVerification: true });
      } catch { /* handled below */ }
      if (!out?.verified) return res.status(400).json({ code: 'failed', why: 'The passkey could not be added.' });
      await store.savePasskey(s.user.id, out.registrationInfo.credential);
      note(s, 'passkey_added', 'Passkey added', 'good');
      res.json({ ok: true });
    });

    r.post(`${BASE}/passkey/confirm/options`, async (req, res) => {
      const s = sessionOf(req);
      const ticket = s.tickets.get(req.body?.ticket);
      if (!ticket || Date.now() > ticket.expires) return res.status(400).json({ code: 'expired', why: 'That request expired. Try again.' });
      const passkeys = await store.getPasskeys(s.user.id);
      if (!passkeys.length) return res.status(409).json({ code: 'no_passkey', why: 'This account has no passkey yet, so this action stays blocked.' });
      const options = await generateAuthenticationOptions({ rpID: site.hostname, userVerification: 'required', allowCredentials: passkeys.map(({ id, transports }) => ({ id, transports })) });
      ticket.challenge = options.challenge;
      res.json(options);
    });

    r.post(`${BASE}/passkey/confirm/verify`, async (req, res) => {
      const s = sessionOf(req);
      const failed = () => res.status(400).json({ code: 'failed', why: 'Not confirmed.' });
      const ticket = s.tickets.get(req.body?.ticket);
      const expected = ticket?.challenge;
      if (ticket) delete ticket.challenge;
      if (!expected || Date.now() > ticket.expires) return failed();
      const credential = (await store.getPasskeys(s.user.id)).find((p) => p.id === req.body?.response?.id);
      if (!credential) return failed();
      let out;
      try {
        out = await verifyAuthenticationResponse({ response: req.body.response, expectedChallenge: expected, expectedOrigin: site.origin, expectedRPID: site.hostname, credential, requireUserVerification: true });
      } catch { /* handled below */ }
      if (!out?.verified) return failed();
      await store.updateCounter(s.user.id, credential.id, out.authenticationInfo.newCounter);
      await store.rememberDevice(s.user.id, s.device);

      if (ticket.target === 'resume') { s.resumeUntil = Date.now() + RESUME_MS; s.tickets.delete(req.body.ticket); }
      else ticket.verified = true;
      s.doubts = {};
      s.context = s.seen;
      await s.engine.confirmed();
      note(s, 'passkey_confirmed', 'Confirmed with passkey', 'good');
      res.json({ ok: true });
    });
    return r;
  }

  return { routes, protect, guard, login, trust, logout, inspect, sessions: listSessions, activity, endSession, onActivity };
}
