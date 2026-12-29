// The policy: what happens to the user. Always part of the open core. An engine
// only gives an opinion about "is this a human?"; it cannot allow anything itself.
export const TELEMETRY_FRESH_MS = 20_000;

// kind: 'read' | 'sensitive'. always: ask for a passkey however good it looks.
export function decide({ human, sameUser, telemetryAgeMs, kind, always = false, approved = false }) {
  if (approved) return { outcome: 'allow', why: 'Confirmed with a passkey' };
  if (human.label === 'automated') {
    return kind === 'read'
      ? { outcome: 'paused', why: 'This session looks automated' }
      : { outcome: 'step_up', why: 'This session looks automated' };
  }
  if (kind === 'read') return { outcome: 'allow', why: 'Normal access' };
  if (always) return { outcome: 'step_up', why: 'This action always needs a passkey' };
  if (sameUser.state !== 'confirmed') return { outcome: 'step_up', why: sameUser.reasons[0] };
  if (human.available === false) return { outcome: 'step_up', why: 'Activity checks are unavailable right now' };
  if (telemetryAgeMs > TELEMETRY_FRESH_MS) return { outcome: 'step_up', why: 'No recent activity signals from this browser' };
  if (human.label !== 'human') return { outcome: 'step_up', why: 'Not sure a person is operating this session' };
  return { outcome: 'allow', why: 'A person, on the device that logged in' };
}
