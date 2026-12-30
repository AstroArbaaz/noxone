// Talks to an engine running somewhere else, open or commercial, over HTTP.
// Timeouts and failures are handled by engine-host.js.
import { UnknownSubject } from '../engine-host.js';

export function createRemoteEngine({ url, key }) {
  const base = new URL(url);
  const local = ['localhost', '127.0.0.1', '[::1]'].includes(base.hostname);
  if (base.protocol !== 'https:' && !(base.protocol === 'http:' && local)) throw new Error('ENGINE_URL must use https unless the engine is on this machine');
  if (!key) throw new Error('ENGINE_KEY is required with ENGINE_URL');
  const root = base.href.replace(/\/$/, '');

  async function post(method, body, signal) {
    const res = await fetch(`${root}/v1/${method}`, {
      method: 'POST', redirect: 'error', signal, body: JSON.stringify(body),
      headers: { 'content-type': 'application/json', authorization: `Bearer ${key}` },
    });
    const data = await res.json().catch(() => null);
    const fail = (message, noTrip = false) => Object.assign(new Error(message), noTrip ? { noTrip: true } : {});
    if (res.status === 404 && data?.code === 'unknown_subject') throw new UnknownSubject();
    if (data?.code === 'key_expired') throw fail('The engine API key has expired. Renew it, or remove `engine` to use the built-in one', true);
    if (res.status === 429) throw fail('The engine API key hit its per-minute call limit', true);
    if (res.status === 401) throw fail('The engine did not accept the API key', true);
    if (!res.ok) throw fail(`Engine answered ${res.status}`);
    return data;
  }

  return {
    open: (subject, context, signal) => post('open', { subject, context }, signal),
    observe: (subject, telemetry, signal) => post('observe', { subject, telemetry }, signal),
    read: (subject, signal) => post('read', { subject }, signal),
    confirmed: (subject, signal) => post('confirmed', { subject }, signal),
    close: (subject, signal) => post('close', { subject }, signal),
  };
}
