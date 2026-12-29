// The only activity data an engine can ever receive. The browser is untrusted
// and engines may be closed, so the open core enforces this list itself:
// anything not named here is dropped, and everything else is forced to a number
// or a yes/no.
const num = (v, hi = 1e6) => (Number.isFinite(v) ? Math.min(hi, Math.max(0, v)) : 0);

export function sanitizeTelemetry(t) {
  const { pointer, typing, clicks, environment } = t ?? {};
  const p = pointer ?? {}, k = typing ?? {}, c = clicks ?? {}, e = environment ?? {};
  return {
    pointer: { samples: num(p.samples), straightness: num(p.straightness, 1), jitter: num(p.jitter, 4) },
    clicks: {
      mouse: num(c.mouse), touch: num(c.touch), keyboard: num(c.keyboard),
      deadCentre: num(c.deadCentre), jumped: num(c.jumped), untrusted: num(c.untrusted),
      pressMs: num(c.pressMs),
    },
    typing: {
      keys: num(k.keys), dwellMs: num(k.dwellMs), flightSd: num(k.flightSd),
      autofills: num(k.autofills), pastes: num(k.pastes),
    },
    environment: { webdriver: e.webdriver === true, softwareGpu: e.softwareGpu === true },
  };
}

export const sanitizeContext = (c) => ({
  ua: String(c?.ua ?? '').slice(0, 512),
  platform: String(c?.platform ?? '').slice(0, 64),
});
