# The NoxOne gateway

Use the gateway to protect an app written in **any language**. It is a small program that sits in front of your app:

```
browser  ->  NoxOne gateway  ->  your app (Python, Go, PHP, Ruby, Java, ...)
```

It checks every request under `/api`, asks for a passkey when needed, and passes on only what your rules allow. Your app reads one header to learn who the user is.

The gateway itself needs Node 22.13 or newer on the server. Your app does not. If your app already uses Express, you can use the [server SDK](SDK.md) instead.

The gateway is one of two halves. The other is the [browser SDK](BROWSER.md), which goes in your web page. Every app needs both.

It has been tested with the [Python](../examples/python/app.py) and [Ruby](../examples/ruby/app.rb) examples. Other languages use the same headers, but have not been tested yet.

## Set it up

**1. Install it**

```
npm install github:AstroArbaaz/noxone#v0.3.0
```

**2. Write `noxone.json`**

```json
{
  "origin": "https://app.example.com",
  "upstream": "http://127.0.0.1:8000",
  "name": "My app",
  "protect": "/api",
  "rules": [
    { "method": "POST", "path": "/api/login", "guard": "public" },
    { "method": "GET", "path": "/api/me", "guard": "read" },
    { "method": "POST", "path": "/api/transfer", "guard": "sensitive" },
    { "method": "POST", "path": "/api/email", "guard": "always" }
  ]
}
```

**3. Start it**, with the same `NOXONE_SECRET` for the gateway and your app:

```
export NOXONE_SECRET=$(openssl rand -hex 32)
npx noxone-gateway noxone.json
```

## What your app does

**Check the secret on every request.** `X-NoxOne-Secret` must equal `NOXONE_SECRET`. This is what stops someone skipping the gateway and claiming to be another user. Compare it in constant time, and keep the app's port closed to the outside too.

**Say who signed in.** After you have checked the password, add a header to your response:

| Response header | Meaning |
|---|---|
| `X-NoxOne-Login: id=ana&name=Ana` | This user signed in. Values are form-encoded. Add `trusted=1` only right after signup, or after a check stronger than a password |
| `X-NoxOne-Trust: 1` | You confirmed the signed-in user another way, such as an emailed code |
| `X-NoxOne-Logout: 1` | End this session |

They count only on responses under `protect` with a status below 400, and never reach the browser. Never put user input in these headers without encoding it.

**Read who the user is:**

| Request header | Meaning |
|---|---|
| `X-NoxOne-User` | The signed-in user's id, percent-encoded. Missing when signed out |
| `X-NoxOne-Session` | The session's id. Safe to store; it is not the cookie |

The gateway removes any `X-NoxOne-*` header a visitor sends.

In Python:

```python
# After your own password check
self.send_header("X-NoxOne-Login", urlencode({"id": user.id, "name": user.name}))

# On every other request: the gateway has already checked it
user_id = unquote(self.headers["X-NoxOne-User"])
```

## What your page does

The gateway is the server half. Your page also needs the other half, the **[browser SDK](BROWSER.md)**. The gateway serves it, so there is nothing to install:

```html
<script type="module">
  import { NoxOne } from '/noxone/client.js';
  const nox = await NoxOne.start();
  await nox.request('POST', '/api/transfer', { amount: 25 });
</script>
```

**Use `nox.request` for everything under `protect`.** Plain `fetch` is not signed, and an unsigned request ends the session.

## Rules

The first rule that matches wins. In a path, `:id` matches one part and a final `*` matches the rest.

| Guard | What it does |
|---|---|
| `public` | No login needed. The request must still be signed |
| `read` | Needs a login. Pauses if the session looks automated |
| `sensitive` | Also asks for a passkey when anything is in doubt |
| `always` | Asks for a passkey every time |

**A route you forget is still guarded:** `GET` becomes `read`, and everything else becomes `sensitive`.

**Paths outside `protect` are passed on unchecked.** Keep only pages and files there, never actions or private data.

If your framework can change the method from inside the request, such as `_method` in a form, turn that off. The gateway removes the headers that do this.

## Settings

| Setting | Default | |
|---|---|---|
| `origin` | required | The address people use. https, except on localhost |
| `upstream` | required | Where your app runs |
| `protect` | `/api` | The part of the site to check |
| `rules` | `[]` | See above |
| `name` | `NoxOne` | Shown in the passkey prompt |
| `mode` | `enforce` | `shadow` logs what the rules would stop, without stopping it |
| `listen` | `{ "host": "127.0.0.1", "port": 3000 }` | Where the gateway listens. `PORT` also works |
| `store` | `noxone.db` | The file for passkeys and known devices. Back it up |
| `admin` | off | `{ "port": 3001 }` turns on the lookups below |
| `engineUrl` | built-in engine | A remote engine. Its key goes in `NOXONE_API_KEY` |
| `bodyLimit` | `100kb` | Largest request body under `protect` |
| `timeoutMs` | `30000` | How long your app may go quiet |

The gateway speaks plain http. Put it behind whatever handles https for you today.

## Look up sessions and activity

With `admin` on and `NOXONE_ADMIN_KEY` set (16+ characters), any language can ask:

```
curl -H "Authorization: Bearer $NOXONE_ADMIN_KEY" http://127.0.0.1:3001/users/ana
curl -X POST -H "Authorization: Bearer $NOXONE_ADMIN_KEY" http://127.0.0.1:3001/sessions/<id>/end
```

The first returns `{ sessions, activity }`, [in this shape](SDK.md#see-activity-and-how-a-session-looks). Keep this port private.

## Limits

- **One gateway process.** Sessions are in memory, so a restart signs everyone out. Passkeys and known devices are kept.
- **JSON requests under `protect`.** No WebSockets anywhere, and no uploads over `bodyLimit` under `protect`.
- **Browser apps only.** There is no SDK for native phone apps yet.
- The [known gaps](../README.md#known-gaps) apply here too.
