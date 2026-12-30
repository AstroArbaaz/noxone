# The browser SDK

NoxOne has two halves, and every app needs both:

| Half | Where it runs | What it does |
|---|---|---|
| **Browser SDK** (this guide) | In your web page | Signs each request, sums up how the page is being used, and shows the passkey prompt |
| **[Gateway](GATEWAY.md)** or **[server SDK](SDK.md)** | On your server | Checks each request and applies your rules |

Set up the server half first, because it serves the browser SDK. This half is JavaScript whatever your server is written in.

## Add it to a page

There is nothing to install. The gateway and the server SDK both serve it from your own site:

```html
<script type="module">
  import { NoxOne } from '/noxone/client.js';

  const nox = await NoxOne.start();
  const me = await nox.request('GET', '/api/me');
</script>
```

### With a bundler

If you build your front end with Vite, webpack or similar, install the package and import it instead:

```
npm install github:AstroArbaaz/noxone#v0.3.0
```

```js
// nox.js: start once, and share it with the rest of your app
import { NoxOne } from 'noxone/browser';

export const nox = NoxOne.start();
```

```js
import { nox } from './nox.js';

const out = await (await nox).request('POST', '/api/transfer', { amount: 25 });
```

The page and the server half must be on the same site address. In development, have your dev server pass `/noxone` and `/api` to it. If your framework also renders pages on the server, start NoxOne only in the browser.

## Send requests

**Use `nox.request` for every address your server half protects.** Plain `fetch` is not signed, and an unsigned request ends the session.

```js
const out = await nox.request('POST', '/api/transfer', { amount: 25 });
if (out.ok) showBalance(out.data.balance);
else showMessage(out.data.why);
```

It sends and receives JSON. If your rules ask for a passkey, it shows the prompt and then sends the request again by itself. You get back `{ ok, status, data }`.

When `ok` is false, `data.code` says what happened. If your own app refused the request, `data` is whatever your app sent.

| `status` | `data.code` | Meaning |
|---|---|---|
| 401 | `login_required` | Nobody is signed in |
| 401 | `session_ended` | The session is over. See [When a session ends](#when-a-session-ends) |
| 403 | `step_up` | A passkey was needed and not given. `data.confirm` says why |
| 403 | `paused` | The session looks automated, and a passkey was not given |

`data.confirm` is `no_passkey`, `cancelled`, `expired` or `failed`.

## Sign in and out

Your own login form stays. Send it through `nox.request`, and your server tells NoxOne who signed in:

```js
const out = await nox.request('POST', '/api/login', { name, password });
```

Sign out the same way, with your own sign-out address.

## Add a passkey

Offer this soon after someone signs up. Without a passkey, a person NoxOne is unsure about cannot do sensitive actions.

```js
const out = await nox.addPasskey();
showMessage(out.ok ? 'Passkey added' : out.why);
```

It works within 5 minutes of signing in on a device the user has used before, and only for the first passkey.

## Explain the passkey prompt

By default the browser's prompt appears with no introduction. To explain it first, pass `onConfirm`:

```js
const nox = await NoxOne.start({
  async onConfirm({ why, paused, confirm }) {
    showMessage(`${why}. Confirm with your passkey.`);
    return confirm();
  },
});
```

`paused` is `true` when even reading has stopped.

## When a session ends

```js
nox.addEventListener('ended', (event) => {
  if (event.detail.loggedIn) location.reload();   // another tab has signed in again
  else showSignIn();
});
```

A new signed-out session starts by itself, so the user can sign in without reloading. `event.detail.recovered` is `false` if that failed, usually because cookies are blocked.

## Reference

| Call | What it does |
|---|---|
| `await NoxOne.start({ onConfirm, intervalMs })` | Starts the checks. Call it once per page. `intervalMs` is how often activity is reported, 3000 by default |
| `await nox.request(method, path, body)` | Sends signed JSON. Returns `{ ok, status, data }` |
| `await nox.addPasskey()` | Returns `{ ok, code, why }` |
| `nox.addEventListener('ended', fn)` | The session is over |
| `nox.stop()` | Stops watching and reporting |

## What it reports

Totals and averages of movement, clicks and typing rhythm, whether the browser says it is automated, and whether it has a real graphics card. It never reports which keys were pressed, what was typed or where the pointer was. Reports go to your own server.

## What it needs

- https, or `localhost` while you develop. Use `localhost`, not `127.0.0.1`, or passkeys won't work.
- Cookies and site storage. The signing key is kept in the browser and page scripts cannot read it.
- A web browser. There is no SDK for native phone apps, and no TypeScript types yet.
