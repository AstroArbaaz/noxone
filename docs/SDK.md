# Using the NoxOne SDK

NoxOne adds two running checks to an app that already has a login: **is this a human**, and **is it still the same user**. When in doubt, it asks for a passkey.

You need Node 20+, Express 5, and one server process (see [Limits](#limits)).

## Install

NoxOne is installed from GitHub. It is not published on npm, so do not run `npm install noxone`: a package with that name would not be ours.

```
npm install github:AstroArbaaz/noxone#v0.2.0 express
```

## Quick start

These two files are a complete app. `npm run test:sdk` runs exactly this code. Your project needs `"type": "module"` in `package.json`.

**server.js**

<!-- file: server.js -->
```js
import crypto from 'node:crypto';
import express from 'express';
import { createNoxOne } from 'noxone';

const PORT = Number(process.env.PORT ?? 3100);
const nox = createNoxOne({ origin: `http://localhost:${PORT}`, name: 'My app' });

const app = express();
app.get('/', (req, res) => res.sendFile('index.html', { root: import.meta.dirname }));
app.use(nox.routes());            // NoxOne's own endpoints, under /noxone
app.use('/api', nox.protect());   // every /api request must be signed

// Your own login. NoxOne does not check passwords.
const users = new Map();
const hash = (password, salt) => crypto.scryptSync(String(password), salt, 32);

app.post('/api/signup', async (req, res) => {
  const { name, password } = req.body ?? {};
  if (!name || !password || users.has(name)) return res.status(400).json({ why: 'Pick another name.' });
  const salt = crypto.randomBytes(16);
  users.set(name, { salt, hash: hash(password, salt), balance: 1000, email: '' });
  await nox.login(req, res, { id: name, name }, { trusted: true });
  res.json({ ok: true });
});

app.post('/api/login', async (req, res) => {
  const { name, password } = req.body ?? {};
  const user = users.get(name);
  if (!user || !crypto.timingSafeEqual(hash(password, user.salt), user.hash)) return res.status(401).json({ why: 'Wrong name or password.' });
  await nox.login(req, res, { id: name, name });
  res.json({ ok: true });
});

app.post('/api/logout', (req, res) => { nox.logout(req); res.json({ ok: true }); });

// Your protected routes.
app.get('/api/me', nox.guard('read'), (req, res) => {
  const { balance, email } = users.get(req.nox.user.id);
  res.json({ name: req.nox.user.name, balance, email });
});
app.post('/api/transfer', nox.guard('sensitive'), (req, res) => {
  const user = users.get(req.nox.user.id);
  const amount = Number(req.body?.amount);
  if (!Number.isInteger(amount) || amount < 1 || amount > user.balance) return res.status(400).json({ why: 'Invalid amount.' });
  user.balance -= amount;
  res.json({ balance: user.balance });
});
app.post('/api/email', nox.guard('sensitive', { always: true }), (req, res) => {
  users.get(req.nox.user.id).email = String(req.body?.email);
  res.json({ email: req.body?.email });
});
app.listen(PORT, '127.0.0.1', () => console.log(`Open http://localhost:${PORT}`));

// For your team only: a separate port that is not reachable from outside.
const admin = express();
admin.get('/users/:id', async (req, res) => res.json({
  sessions: await nox.sessions(req.params.id),
  activity: nox.activity(req.params.id),
}));
admin.post('/sessions/:id/end', (req, res) => res.json({ ended: nox.endSession(req.params.id) }));
admin.listen(Number(process.env.ADMIN_PORT ?? 3101), '127.0.0.1');
```

**index.html**

<!-- file: index.html -->
```html
<!doctype html>
<meta charset="utf-8">
<title>My app</title>
<form id="signin">
  <input name="name" placeholder="Name" required>
  <input name="password" type="password" placeholder="Password" required>
  <button value="login">Sign in</button> <button value="signup">Create account</button>
</form>
<div id="app" hidden>
  <p>Balance: <b id="balance"></b></p>
  <button id="addPasskey">Add passkey</button>
  <button id="transfer">Transfer 25</button>
  <button id="email">Change email</button>
  <button id="logout">Sign out</button>
</div>
<p id="message" role="status"></p>

<script type="module">
  import { NoxOne } from '/noxone/client.js';
  const $ = (id) => document.getElementById(id);
  const say = (text) => { $('message').textContent = text; };

  const nox = await NoxOne.start();

  async function load() {
    const me = await nox.request('GET', '/api/me');
    $('app').hidden = !me.ok;
    $('signin').hidden = me.ok;
    if (me.ok) $('balance').textContent = me.data.balance;
    else if (me.data.code === 'paused') say('Paused. Confirm with a passkey to continue.');
  }

  $('signin').addEventListener('submit', async (e) => {
    e.preventDefault();
    const { name, password } = e.target.elements;
    const out = await nox.request('POST', `/api/${e.submitter.value}`, { name: name.value, password: password.value });
    say(out.ok ? '' : out.data.why);
    if (out.ok) await load();
  });
  $('addPasskey').onclick = async () => { const out = await nox.addPasskey(); say(out.ok ? 'Passkey added' : out.why); };
  $('transfer').onclick = async () => {
    const out = await nox.request('POST', '/api/transfer', { amount: 25 });
    say(out.ok ? 'Transferred' : out.data.why);
    if (out.ok) $('balance').textContent = out.data.balance;
  };
  $('email').onclick = async () => {
    const out = await nox.request('POST', '/api/email', { email: 'new@example.com' });
    say(out.ok ? 'Email changed' : out.data.why);
  };
  $('logout').onclick = async () => { await nox.request('POST', '/api/logout'); location.reload(); };

  nox.addEventListener('ended', (e) => {
    if (e.detail.loggedIn) return load();
    $('app').hidden = true;
    $('signin').hidden = false;
    say('Your session has ended. Sign in again.');
  });
  await load();
</script>
```

Run `node server.js` and open http://localhost:3100. Use `localhost`, not `127.0.0.1`, or passkeys won't work.

## See activity and how a session looks

These run on your server.

| Call | Gives you |
|---|---|
| `await nox.inspect(req)` | The session behind this request |
| `await nox.sessions(userId)` | All of a user's open sessions |
| `nox.activity(userId, { limit })` | What happened, newest first, including closed sessions. Keeps the last 200 per user |
| `nox.onActivity(fn)` | Calls `fn(entry)` as things happen. Returns a function that stops it |
| `nox.endSession(sessionId)` | Signs that session out. `false` if it was already gone |

**Do not send these results to the user's browser.** Scores and reasons let an attacker practise until they pass. Show them on an internal page, behind your own staff login.

A session looks like this:

```js
{
  id: 'b1f0…',               // safe to store; it is not the cookie
  userId: 'ana',
  startedAt: 1798570000000, lastSeenAt: 1798570060000,
  looks: 'human',            // 'human' | 'unsure' | 'automated'
  score: 0.13,               // 0 = human, 1 = automated
  reasons: { against: [], for: ['Typing rhythm looked natural'] },
  engineAvailable: true,     // false while detection is down
  sameUser: { state: 'confirmed', reasons: [] },   // or 'doubt', with reasons
  device: { id: '…', userAgent: '…', platform: 'macOS' },
  input: {                   // the last report with activity in it, or null
    at: 1798570058000,
    pointer: { samples: 60, straightness: 0.93, jitter: 0.2 },
    clicks: { mouse: 1, touch: 0, keyboard: 0, deadCentre: 0, jumped: 0, untrusted: 0, pressMs: 90 },
    typing: { keys: 14, dwellMs: 88, flightSd: 60, autofills: 0, pastes: 0 },
    environment: { webdriver: false, softwareGpu: false },
  },
  log: [ /* its last 12 activity entries */ ],
}
```

An activity entry:

```js
{ at: 1798570060000, type: 'stopped', text: 'Stopped /api/email. This action always needs a passkey',
  tone: 'warn', sessionId: 'b1f0…', userId: 'ana', method: 'POST', path: '/api/email' }
```

| Type | Meaning |
|---|---|
| `login`, `logout`, `ended` | Signed in, signed out, or ended by `endSession` |
| `allowed` | A sensitive action passed the checks and went through |
| `rejected` | It passed the checks, but your route answered with an error |
| `stopped`, `would_stop` | A passkey was needed. `would_stop` is shadow mode |
| `passkey_added`, `passkey_confirmed`, `trusted` | Passkey added or used, or you called `trust` |
| `doubt`, `alert` | The browser changed, or a session cookie was misused |

History is lost on restart. To keep it, save it yourself:

```js
nox.onActivity((entry) => db.activity.insert(entry));
```

## Server reference

### `createNoxOne(options)`

| Option | Default | |
|---|---|---|
| `origin` | required | Your site's address, such as `https://app.example.com`. Must be https, except on localhost |
| `name` | `'NoxOne'` | Shown in the passkey prompt |
| `store` | in memory | Where passkeys and devices are kept. [Set this in production](#keep-passkeys-in-your-database) |
| `mode` | `'enforce'` | `'shadow'` logs what `guard` would stop, without stopping it. Unsigned requests are still refused |
| `engine` | basic engine | `{ url, key }` for a remote engine, where `key` is its API key, or an object with the methods in `src/engine-host.js` |
| `bodyLimit` | `'100kb'` | Largest request body |
| `debug` | `false` | Sends scores and reasons to the browser. Never use it in production |

### Methods

| Call | What it does |
|---|---|
| `app.use(nox.routes())` | NoxOne's endpoints. Mount at the root of the site |
| `app.use('/api', nox.protect())` | Refuses requests without a valid signature. **Put it before `express.json()`**; it reads the body for you |
| `nox.guard('read')` | Needs a signed-in user. Pauses if the session looks automated |
| `nox.guard('sensitive')` | Also asks for a passkey when anything is in doubt |
| `nox.guard('sensitive', { always: true })` | Asks for a passkey every time |
| `await nox.login(req, res, { id, name }, { trusted })` | Starts a signed-in session. Call it before you send the response |
| `await nox.trust(req)` | Marks the current device as confirmed |
| `nox.logout(req)` | Ends the session |

After `protect()`, `req.nox` is `{ user, sessionId }`; `user` is `null` when signed out. **`protect()` alone does not require a login, so give every private route a `guard`.**

### Existing users, and `trusted`

A login on a new device is in doubt, and a passkey cannot be added while in doubt. That stops a stolen password becoming a permanent passkey, but it also means **your existing users cannot add their first passkey** until you confirm them another way, such as an emailed code:

```js
app.post('/api/verify-code', async (req, res) => {
  if (!req.nox.user || !await codeIsRight(req.nox.user.id, req.body.code)) return res.status(400).json({ why: 'Wrong code.' });
  await nox.trust(req);   // they can now add a passkey, for 5 minutes
  res.json({ ok: true });
});
```

Pass `trusted: true` to `login` only right after signup, or after a check stronger than a password.

### Keep passkeys in your database

The default store forgets everything on restart. Pass an object with these async methods:

| Method | |
|---|---|
| `getPasskeys(userId)` | Array of saved passkeys, or `[]` |
| `savePasskey(userId, passkey)` | `passkey` is `{ id, publicKey, counter, transports }`. `publicKey` is bytes; return it as a `Uint8Array` |
| `updateCounter(userId, passkeyId, counter)` | |
| `isKnownDevice(userId, deviceId)` | `true` or `false` |
| `rememberDevice(userId, deviceId)` | |

## Browser reference

Import from `/noxone/client.js`, or from `noxone/browser` with a bundler. The server needs `nox.routes()` either way.

| Call | What it does |
|---|---|
| `await NoxOne.start({ onConfirm })` | Starts the checks. Call once per page |
| `await nox.request(method, path, body)` | Sends signed JSON, showing the passkey prompt if needed. Returns `{ ok, status, data }` |
| `await nox.addPasskey()` | Returns `{ ok, code, why }` |
| `nox.stop()` | Stops watching and reporting |

**Use `nox.request` for everything under `protect()`.** Plain `fetch` is not signed, and an unsigned request ends the session.

To explain the passkey prompt first, pass `onConfirm`:

```js
const nox = await NoxOne.start({
  async onConfirm({ why, paused, confirm }) {
    showMessage(`${why}. Confirm with your passkey.`);
    return confirm();
  },
});
```

If it was not confirmed, `request` returns status 403, and `data.confirm` says why: `no_passkey`, `cancelled`, `expired` or `failed`.

The `ended` event fires when the session is over. `event.detail.loggedIn` is `true` if another tab has already signed in again, and `recovered` is `false` if cookies seem to be blocked.

## Going live

1. Set `origin` to your https address, and `store` to your database.
2. Start with `mode: 'shadow'` and read the `would_stop` entries. The scoring weights are hand-set, and false alarms on real people have not been measured.
3. Mark serious actions `always: true`. Automation that carefully imitates a person can score as human.
4. Rate-limit your login and `/noxone/hello`.
5. Get privacy advice. Activity summaries can be personal data, even without keys or positions.

## Limits

- **One server process.** Sessions are in memory, so a restart signs everyone out, and several processes would not share sessions.
- **JSON through `nox.request`.** No file uploads, streaming or WebSockets under `protect()`.
- **One passkey per user,** with no built-in recovery if it is lost.
- **Express 5 only,** and no TypeScript types yet.
