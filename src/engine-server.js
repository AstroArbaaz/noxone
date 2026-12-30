// Runs an engine as its own service. It serves the basic engine here; a
// commercial engine only has to speak the same five calls.
//   ENGINE_KEY=<long random text> npm run engine
import crypto from 'node:crypto';
import { once } from 'node:events';
import { fileURLToPath } from 'node:url';
import express from 'express';
import { UnknownSubject } from './engine-host.js';
import { createBasicEngine } from './engines/basic.js';

function oneKey(key) {
  if (!key || key.length < 16) throw new Error('ENGINE_KEY must be at least 16 characters');
  const digest = (x) => crypto.createHash('sha256').update(x).digest();
  const expected = digest(key);
  return (given) => (crypto.timingSafeEqual(digest(given), expected) ? { customer: 'default' } : {});
}

// Give it one `key`, or an `authorize(key)` function for many customers. authorize
// returns { customer } to let the request in, or { status, code } to refuse it.
// It speaks plain http: only change `host` when something in front handles https.
export async function startEngineServer({ key, authorize = oneKey(key), port = 4000, host = '127.0.0.1', engine = createBasicEngine() }) {
  const app = express();
  app.disable('x-powered-by');
  app.use(async (req, res, next) => {
    const { customer, status = 401, code = 'bad_key' } = await authorize(/^Bearer (.+)$/.exec(req.headers.authorization ?? '')?.[1] ?? '');
    if (customer === undefined) return res.status(status).json({ code });
    req.customer = customer;
    next();
  });
  app.use(express.json({ limit: '20kb' }));
  app.use((err, _req, res, next) => (err?.type === 'entity.parse.failed' ? res.status(400).json({ code: 'bad_json' }) : next(err)));

  const route = (method, input) => app.post(`/v1/${method}`, async (req, res) => {
    const subject = req.body?.subject;
    if (typeof subject !== 'string' || !subject || subject.length > 64) return res.status(400).json({ code: 'bad_subject' });
    try {
      res.json((await engine[method](`${req.customer}:${subject}`, ...(input ? [req.body[input]] : []))) ?? {});
    } catch (err) {
      if (err instanceof UnknownSubject) return res.status(404).json({ code: 'unknown_subject' });
      throw err;
    }
  });
  route('open', 'context'); route('observe', 'telemetry'); route('read'); route('confirmed'); route('close');

  const server = app.listen(port, host);
  await once(server, 'listening');
  return server;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const server = await startEngineServer({ key: process.env.ENGINE_KEY, port: Number(process.env.PORT ?? 4000) });
  console.log(`Engine on http://localhost:${server.address().port}`);
}
