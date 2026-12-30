# NoxOne

Continuous authentication: normal login, plus a background layer that keeps asking two questions:

1. **Is this a human?** A score from 0 (human) to 1 (automated), with reasons.
2. **Is it the same user?** Same device key and same browser as the login.

This is a prototype. Do not put real accounts behind it.

## Run it

Needs Node 20 or newer.

```
npm install
npm start
```

Open http://localhost:3000 (use `localhost`, not `127.0.0.1`, or passkeys won't work). Create an account with a made-up password, add a passkey, then try a transfer.

| Command | What it does |
|---|---|
| `npm test` | Tests the scoring rules, policy, engine failures, SDK methods and signed requests |
| `npm run test:page` | Tests the page in a browser, on its own server. Needs the same Chromium install as below |
| `npm run test:sdk` | Installs the SDK in a temporary project, runs the guide's example in a browser, then deletes it. Needs internet |
| `npm run test:gateway` | Installs the gateway in a temporary project and runs the Python and Ruby examples behind it in a browser. Needs `python3`, `ruby` and internet |
| `npm run attack` | Attacks the running demo with an automated browser. Run `npx playwright install chromium` once first |
| `npm run engine` | Runs the basic engine as a separate service. Needs `ENGINE_KEY` |
| `MODE=shadow npm start` | Logs what it would have stopped, without stopping it |

## What happens when

| Session looks | Reading | Sensitive action | Action marked "always" |
|---|---|---|---|
| Human, same user | Allowed | Allowed | Passkey |
| Unsure, new device, or no activity signals | Allowed | Passkey | Passkey |
| Automated | Paused until passkey | Passkey | Passkey |
| Cookie used without the device key | Session ended | Session ended | Session ended |

A passkey approves one exact request. It is not a general pass for the next few minutes. The exception is un-pausing reads, which lasts 5 minutes.

## Open core

Everything that runs in the user's browser, or decides what happens to them, is in this repository. Only the opinion "is this a human?" can come from somewhere else.

| Part | Where |
|---|---|
| Browser SDK, device keys, passkeys, policy | Here |
| List of data an engine can receive (`src/telemetry.js`) | Here, and enforced here |
| Basic engine | Here, used by default |
| Any other engine, including a commercial one | A separate service, set with `ENGINE_URL` |

**What an engine receives:** a random id, the browser's user agent and platform, and summaries of movement, clicks and typing. Never usernames, field contents, which keys were pressed, cursor positions, or the session id. A remote service also sees your server's IP address.

**When an engine fails** (slow, down, or giving nonsense), readings become "unsure": reading still works and sensitive actions need a passkey. A session already marked as automated stays paused. Users without a passkey cannot do sensitive actions until the engine recovers.

To try a remote engine, use the same key in two terminals:

```
ENGINE_KEY=<16+ random characters> npm run engine
ENGINE_KEY=<the same> ENGINE_URL=http://localhost:4000 npm start
```

`src/engine-host.js` describes the five methods an engine needs.

## Use it in your own app

NoxOne has two halves, and every app needs both:

| Half | Pick | Guide |
|---|---|---|
| **In the browser** | Browser SDK | [docs/BROWSER.md](docs/BROWSER.md) |
| **On the server** | Gateway, for an app in any language | [docs/GATEWAY.md](docs/GATEWAY.md), with working [Python](examples/python/app.py) and [Ruby](examples/ruby/app.rb) apps |
| | or the server SDK, for Express | [docs/SDK.md](docs/SDK.md) |

The server half sets the rules. In Express:

```js
app.get('/api/account', nox.guard('read'), handler);
app.post('/api/transfer', nox.guard('sensitive'), handler);
app.post('/api/email', nox.guard('sensitive', { always: true }), handler);
```

The browser half sends the requests:

```js
const nox = await NoxOne.start();
await nox.request('POST', '/api/transfer', { amount: 25 });
```

## Files

- `src/index.js`: the server SDK: signed requests, passkeys, `guard`, activity lookups.
- `src/browser/client.js`: the browser SDK.
- `src/policy.js`: what happens to the user.
- `src/telemetry.js`: the data an engine may receive.
- `src/engine-host.js`: timeouts, checks and the safe fallback around any engine.
- `src/engines/basic.js`, `remote.js`: the built-in engine, and the client for a remote one.
- `src/engine-server.js`: runs an engine as a service.
- `src/gateway.js`, `gateway-cli.js`: the gateway, for apps in any language.
- `src/sqlite-store.js`: keeps passkeys and known devices in one file.
- `examples/`: Python and Ruby apps behind the gateway.
- `demo/`: the demo app, built on the SDK.
- `test/`: rule, engine, SDK, server and page tests, the disposable-project test, and browser attacks.

## Known gaps

- **Careful imitation passes.** Automation with hand-like movement, running in the user's own browser, scores as human. Mark anything serious as `always`.
- **The weights are hand-set.** False alarms on real people have not been measured.
- **Malware on the user's device** can use the device key, and may be able to copy it from the browser profile. Non-extractable only stops page scripts from reading it; hardware storage is not guaranteed.
- **No TLS fingerprint or network type.** Node cannot see these reliably. Add them in `contextOf` in `src/index.js` from your edge proxy.
- **No approved AI agents yet.** Every agent is treated as unwanted automation.

## Before production

Replace the demo login with a proven identity system, then follow [Going live](docs/SDK.md#going-live).

## Licence

Everything in this repository is under the [MIT licence](LICENSE). An engine that runs as a separate service is a separate work and can have its own licence. The licence covers the code, not the NoxOne name or logo.

## Report a vulnerability

[Report it privately on GitHub](https://github.com/AstroArbaaz/noxone/security/advisories/new). Please do not open a public issue.
