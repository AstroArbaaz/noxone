// The NoxOne gateway: protects an app written in any language. It sits in front
// of the app, checks each request, and passes on only what the rules allow.
// See docs/GATEWAY.md.
import crypto from 'node:crypto';
import { once } from 'node:events';
import http from 'node:http';
import https from 'node:https';
import { pipeline } from 'node:stream';
import express from 'express';
import { createNoxOne } from './index.js';

const GUARDS = ['public', 'read', 'sensitive', 'always'];
// These describe one connection, so they are never passed on.
const HOP = ['connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization', 'proxy-connection', 'te', 'trailer', 'transfer-encoding', 'upgrade'];
// Some frameworks let these change the method or path after our rules have run.
const OVERRIDES = ['x-http-method-override', 'x-http-method', 'x-method-override', 'x-original-url', 'x-rewrite-url'];

// One spelling per path, or null when apps could disagree about what it means.
export function canonicalPath(url) {
  const raw = url.split('?')[0];
  if (!raw.startsWith('/') || /%(?:2f|5c|2e|25|00|3b)|[\\;#]|\/\/|[^\x21-\x7e]/i.test(raw)) return null;
  let path;
  try { path = decodeURIComponent(raw); } catch { return null; }
  if (/[\x00-\x1f\x7f]/.test(path) || path.split('/').some((p) => p === '.' || p === '..')) return null;
  return path.toLowerCase().replace(/(.)\/$/, '$1');
}

export function compileRules(rules = []) {
  const compiled = rules.map(({ method = '*', path, guard }) => {
    if (typeof path !== 'string' || !path.startsWith('/')) throw new Error('Gateway: every rule needs a path starting with /');
    if (!GUARDS.includes(guard)) throw new Error(`Gateway: the rule for ${path} needs a guard: ${GUARDS.join(', ')}`);
    const parts = path.toLowerCase().replace(/(.)\/$/, '$1').split('/').map((part, i, all) => {
      if (part === '*' && i === all.length - 1) return '.+';
      return part.startsWith(':') ? '[^/]+' : part.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    });
    return { method: method.toUpperCase(), pattern: new RegExp(`^${parts.join('/')}$`), guard };
  });
  // First match wins. Anything not listed is guarded: reading needs a login,
  // and everything else counts as sensitive.
  return (method, path) => {
    const m = method === 'HEAD' ? 'GET' : method;
    return compiled.find((r) => (r.method === '*' || r.method === m) && r.pattern.test(path))?.guard ?? (m === 'GET' ? 'read' : 'sensitive');
  };
}

export function createGateway({ origin, upstream, secret, protect = '/api', rules, timeoutMs = 30_000, ...options }) {
  const target = new URL(upstream);
  if (!['http:', 'https:'].includes(target.protocol) || target.pathname !== '/') throw new Error('Gateway: upstream must look like http://127.0.0.1:8000');
  if (!secret || secret.length < 16) throw new Error('Gateway: NOXONE_SECRET must be at least 16 characters');
  const prefix = canonicalPath(protect);
  if (!prefix || prefix === '/') throw new Error('Gateway: protect must be a path such as /api');
  const guardFor = compileRules(rules);
  const nox = createNoxOne({ origin, ...options });
  const guards = { read: nox.guard('read'), sensitive: nox.guard('sensitive'), always: nox.guard('sensitive', { always: true }) };
  const client = target.protocol === 'https:' ? https : http;

  function forward(req, res, next) {
    const headers = {};
    const drop = new Set([...HOP, ...OVERRIDES, ...String(req.headers.connection ?? '').toLowerCase().split(',').map((h) => h.trim())]);
    for (const [k, v] of Object.entries(req.headers)) {
      // Underscores too: some servers read x_noxone_user as X-NoxOne-User.
      if (!drop.has(k) && !k.replaceAll('_', '-').startsWith('x-noxone-') && !['x-proof', 'x-challenge', 'x-request-id'].includes(k)) headers[k] = v;
    }
    // The app never needs the session cookie, so it cannot leak it.
    if (headers.cookie) headers.cookie = headers.cookie.split(/;\s*/).filter((c) => !/^(__Host-)?noxone=/.test(c)).join('; ');
    if (!headers.cookie) delete headers.cookie;
    headers['x-forwarded-for'] = req.socket.remoteAddress ?? '';
    headers['x-forwarded-host'] = req.headers.host ?? '';
    headers['x-forwarded-proto'] = new URL(origin).protocol.slice(0, -1);
    headers['x-noxone-secret'] = secret;
    if (req.nox) {
      headers['x-noxone-session'] = req.nox.sessionId;
      if (req.nox.user) headers['x-noxone-user'] = encodeURIComponent(req.nox.user.id);
      delete headers['content-length'];
      if (req.rawBody.length || !['GET', 'HEAD'].includes(req.method)) headers['content-length'] = req.rawBody.length;
      delete headers['content-encoding']; // rawBody is already unpacked
    } else if (req.headers['transfer-encoding']) headers['transfer-encoding'] = 'chunked';

    const out = client.request({ protocol: target.protocol, hostname: target.hostname.replace(/^\[|\]$/g, ''), port: target.port, method: req.method, path: req.originalUrl, headers, timeout: timeoutMs });
    const failed = () => { if (!res.headersSent) res.status(502).json({ code: 'app_unavailable', why: 'The app did not answer.' }); else res.destroy(); };
    out.on('timeout', () => out.destroy(new Error('timeout')));
    out.on('error', failed);
    res.on('close', () => out.destroy());
    out.on('response', async (back) => {
      try {
        // The app reports logins in response headers. Only on signed requests.
        const said = (name) => back.headers[`x-noxone-${name}`];
        if (req.nox && back.statusCode < 400) {
          if (said('login')) {
            const who = new URLSearchParams(said('login'));
            if (!who.get('id')) throw new Error('X-NoxOne-Login needs an id');
            await nox.login(req, res, { id: who.get('id'), name: who.get('name') ?? who.get('id') }, { trusted: who.get('trusted') === '1' });
          } else if (said('trust') === '1') await nox.trust(req);
          if (said('logout') === '1') nox.logout(req, res);
        }
        const skip = new Set([...HOP, ...String(back.headers.connection ?? '').toLowerCase().split(',').map((h) => h.trim())]);
        for (const [k, v] of Object.entries(back.headers)) {
          if (skip.has(k) || k.startsWith('x-noxone-') || k === 'x-next-challenge') continue;
          if (k === 'set-cookie') res.append('Set-Cookie', v); else res.setHeader(k, v);
        }
        res.status(back.statusCode);
        pipeline(back, res, () => {});
      } catch (err) { back.destroy(); next(err); }
    });
    if (req.nox) out.end(req.rawBody); else pipeline(req, out, () => {});
  }

  const app = express();
  app.disable('x-powered-by');
  app.use((req, res, next) => {
    req.path_ = canonicalPath(req.originalUrl);
    if (req.path_ === null) return res.status(400).json({ code: 'bad_path', why: 'That address is not allowed.' });
    next();
  });
  app.use(nox.routes());
  const signed = nox.protect();
  app.use((req, res, next) => {
    if (req.path_ !== prefix && !req.path_.startsWith(`${prefix}/`)) return forward(req, res, next); // pages and files
    const chain = [...signed];
    const guard = guardFor(req.method, req.path_);
    if (guard !== 'public') chain.push(guards[guard]);
    chain.push(forward);
    const step = (err) => { if (err) return next(err); const fn = chain.shift(); Promise.resolve().then(() => fn(req, res, step)).catch(next); };
    step();
  });
  app.use((err, _req, res, _next) => {
    console.error('[gateway]', err.message);
    if (!res.headersSent) res.status(err.status ?? 500).json({ code: 'error', why: 'Something went wrong.' });
  });

  // For your own tools: sessions and activity, on a separate port with a key.
  function adminApp(key) {
    if (!key || key.length < 16) throw new Error('Gateway: NOXONE_ADMIN_KEY must be at least 16 characters');
    const digest = (x) => crypto.createHash('sha256').update(x).digest();
    const admin = express();
    admin.disable('x-powered-by');
    admin.use((req, res, next) => (crypto.timingSafeEqual(digest(req.headers.authorization ?? ''), digest(`Bearer ${key}`)) ? next() : res.status(401).json({ code: 'bad_key' })));
    admin.get('/users/:id', async (req, res) => res.json({ sessions: await nox.sessions(req.params.id), activity: nox.activity(req.params.id, { limit: 200 }) }));
    admin.post('/sessions/:id/end', (req, res) => res.json({ ended: nox.endSession(req.params.id) }));
    return admin;
  }
  return { app, nox, adminApp };
}

export async function listen(app, port, host) {
  const server = app.listen(port, host);
  await once(server, 'listening');
  return server;
}
