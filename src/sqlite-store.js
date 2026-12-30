// Keeps passkeys and known devices in one file, so they survive a restart.
// Needs Node 22.13 or newer.
import { DatabaseSync } from 'node:sqlite';

export function sqliteStore(file) {
  const db = new DatabaseSync(file);
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA busy_timeout = 5000;
    CREATE TABLE IF NOT EXISTS passkeys (user_id TEXT NOT NULL, id TEXT NOT NULL, public_key BLOB NOT NULL, counter INTEGER NOT NULL, transports TEXT NOT NULL, PRIMARY KEY (user_id, id)) STRICT;
    CREATE TABLE IF NOT EXISTS devices (user_id TEXT NOT NULL, device_id TEXT NOT NULL, PRIMARY KEY (user_id, device_id)) STRICT;
  `);
  const q = {
    get: db.prepare('SELECT * FROM passkeys WHERE user_id = ?'),
    save: db.prepare('INSERT INTO passkeys VALUES (?, ?, ?, ?, ?)'),
    count: db.prepare('UPDATE passkeys SET counter = ? WHERE user_id = ? AND id = ?'),
    known: db.prepare('SELECT 1 FROM devices WHERE user_id = ? AND device_id = ?'),
    remember: db.prepare('INSERT OR IGNORE INTO devices VALUES (?, ?)'),
  };
  return {
    async getPasskeys(user) {
      return q.get.all(String(user)).map((r) => ({ id: r.id, publicKey: new Uint8Array(r.public_key), counter: r.counter, transports: JSON.parse(r.transports) }));
    },
    async savePasskey(user, p) { q.save.run(String(user), p.id, p.publicKey, p.counter, JSON.stringify(p.transports ?? [])); },
    async updateCounter(user, id, counter) { q.count.run(counter, String(user), id); },
    async isKnownDevice(user, device) { return q.known.get(String(user), device) !== undefined; },
    async rememberDevice(user, device) { q.remember.run(String(user), device); },
    close() { db.close(); },
  };
}
