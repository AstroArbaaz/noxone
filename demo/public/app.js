import { NoxOne } from '/noxone/client.js';

const $ = (id) => document.getElementById(id);
const LABEL = { human: 'Human', unsure: 'Unsure', automated: 'Automated' };

function say(text, tone = '') { $('message').textContent = text; $('message').className = tone; }

async function askForPasskey({ why, paused, confirm }) {
  say(`${why}. ${paused ? 'Session paused. ' : ''}Confirm with your passkey to continue.`, 'bad');
  const result = await confirm();
  if (result.ok) say('');
  else say(result.code === 'cancelled' || result.code === 'failed' ? 'Not confirmed, so nothing was changed.' : result.why ?? 'Could not confirm.', 'bad');
  return result;
}

const auth = await NoxOne.start({ onConfirm: askForPasskey });

function show(view) { for (const id of ['login', 'account', 'paused']) $(id).hidden = id !== view; }

function showAccount(a) {
  show('account');
  $('name').textContent = a.name;
  $('balance').textContent = a.balance.toLocaleString('en-US');
  $('email').elements.email.value = a.email;
  $('passkey').hidden = a.hasPasskey;
  if (a.alerts.length) say(`Security alert: ${a.alerts[0].text}.`, 'bad');
}

async function load() {
  const out = await auth.request('GET', '/api/account');
  if (out.status === 200) showAccount(out.data);
  else if (out.data.code === 'login_required' || out.data.code === 'session_ended') show('login');
  else show('paused');
}

// Run one form action at a time and always give the buttons back.
async function busy(form, work) {
  const buttons = form.querySelectorAll('button');
  buttons.forEach((b) => { b.disabled = true; });
  say('');
  try { await work(); } catch { say('Something went wrong. Reload the page and try again.', 'bad'); }
  buttons.forEach((b) => { b.disabled = false; });
}

$('login').addEventListener('submit', (e) => {
  e.preventDefault();
  const f = e.target;
  const action = e.submitter?.value ?? 'login';
  busy(f, async () => {
    const out = await auth.request('POST', `/api/${action}`, { name: f.elements.name.value, password: f.elements.password.value });
    if (out.status !== 200) return say(out.data.why ?? 'Could not sign in.', 'bad');
    f.reset();
    await load();
  });
});

function action(id, path, body, done) {
  $(id).addEventListener('submit', (e) => {
    e.preventDefault();
    busy(e.target, async () => {
      const out = await auth.request('POST', path, body(e.target.elements));
      if (out.status === 200) { showAccount(out.data); say(done(out.data), 'good'); }
      else if (out.data.code === 'invalid') say(out.data.why, 'bad');
    });
  });
}
action('transfer', '/api/transfer', (f) => ({ amount: Number(f.amount.value) }), (a) => `Transferred. New balance $${a.balance.toLocaleString('en-US')}.`);
action('email', '/api/email', (f) => ({ email: f.email.value }), (a) => `Email changed to ${a.email}.`);

$('addPasskey').addEventListener('click', () => busy($('passkey'), async () => {
  const out = await auth.addPasskey();
  if (!out.ok) return say(out.why, 'bad');
  $('passkey').hidden = true;
  say('Passkey added.', 'good');
}));

for (const id of ['logout', 'pausedLogout']) $(id).addEventListener('click', async () => { await auth.signed('POST', '/api/logout', {}); location.reload(); });
$('retry').addEventListener('click', () => busy($('paused'), load));

auth.addEventListener('ended', ({ detail }) => {
  if (detail.loggedIn) { load(); return; } // another tab already signed in again
  show('login');
  say(detail.recovered ? 'Your session has ended. Sign in again.' : 'Your session has ended. Check that cookies are allowed, then reload the page.', 'bad');
});

auth.addEventListener('status', ({ detail: d }) => {
  $('score').textContent = d.human.score.toFixed(2);
  $('label').textContent = LABEL[d.human.label];
  $('label').className = d.human.label;
  $('mark').style.left = `${d.human.score * 100}%`;
  $('reasons').replaceChildren(...[...d.human.against.map((t) => ['against', t]), ...d.human.for.map((t) => ['for', t])].map(([cls, t]) => {
    const li = document.createElement('li'); li.className = cls; li.textContent = t; return li;
  }));
  if (!$('reasons').children.length) { const li = document.createElement('li'); li.textContent = 'Move, click or type to give it something to read.'; $('reasons').append(li); }
  const same = d.sameUser;
  $('same').textContent = same.state === 'none' ? 'Not signed in yet' : same.state === 'confirmed' ? 'Yes, same device key and browser' : `In doubt: ${same.reasons.join(', ')}`;
  $('same').className = `same ${same.state}`;
  $('log').replaceChildren(...d.log.map((l) => {
    const li = document.createElement('li'), time = document.createElement('time');
    time.textContent = new Date(l.at).toLocaleTimeString();
    li.append(time, l.text); if (l.tone !== 'info') li.className = l.tone; return li;
  }));
});

await load();
