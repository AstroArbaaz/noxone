// Remembers passkeys and devices until the process stops. For demos and tests.
// In production, pass an object with the same methods backed by your database.
export function memoryStore() {
  const passkeys = new Map(), devices = new Map();
  const key = String;
  return {
    async getPasskeys(userId) { return passkeys.get(key(userId)) ?? []; },
    async savePasskey(userId, passkey) { passkeys.set(key(userId), [...(passkeys.get(key(userId)) ?? []), passkey]); },
    async updateCounter(userId, passkeyId, counter) {
      const found = passkeys.get(key(userId))?.find((p) => p.id === passkeyId);
      if (found) found.counter = counter;
    },
    async isKnownDevice(userId, deviceId) { return devices.get(key(userId))?.has(deviceId) ?? false; },
    async rememberDevice(userId, deviceId) {
      if (!devices.has(key(userId))) devices.set(key(userId), new Set());
      devices.get(key(userId)).add(deviceId);
    },
  };
}
