import crypto from 'node:crypto';

export const HUMAN = {
  pointer: { samples: 40, straightness: 0.9, jitter: 0.1 },
  clicks: { mouse: 2, pressMs: 80 },
  typing: { keys: 12, dwellMs: 80, flightSd: 60 },
};

// A minimal browser: one device key and one cookie.
export async function device(url) {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const d = { cookie: '', challenge: '' };
  const send = async (method, path, headers, body) => {
    const res = await fetch(url + path, { method, headers: { 'content-type': 'application/json', cookie: d.cookie, ...headers }, body });
    d.cookie = res.headers.getSetCookie().find((c) => /^(__Host-)?noxone=/.test(c))?.split(';')[0] ?? d.cookie;
    d.challenge = res.headers.get('x-next-challenge') ?? d.challenge;
    return { status: res.status, data: await res.json() };
  };
  d.hello = async () => {
    const out = await send('POST', '/noxone/hello', {}, JSON.stringify({ jwk: publicKey.export({ format: 'jwk' }) }));
    d.challenge = out.data.challenge;
  };
  // `sentBody` replaces the body after signing, as a tamperer would.
  d.call = (method, path, body, { sentBody = body, challenge = d.challenge, headers = {} } = {}) => {
    const text = (b) => (b === undefined ? '' : JSON.stringify(b));
    const id = crypto.randomUUID();
    const hash = crypto.createHash('sha256').update(text(body)).digest('base64url');
    const proof = crypto.sign('sha256', Buffer.from([method, path, challenge, id, hash].join('\n')), { key: privateKey, dsaEncoding: 'ieee-p1363' });
    return send(method, path, { 'x-challenge': challenge, 'x-request-id': id, 'x-proof': proof.toString('base64url'), ...headers }, sentBody === undefined ? undefined : text(sentBody));
  };
  await d.hello();
  return d;
}
