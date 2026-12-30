#!/usr/bin/env node
// noxone-gateway [noxone.json]
import fs from 'node:fs';
import { createGateway, listen } from './gateway.js';

try {
  const file = process.argv[2] ?? 'noxone.json';
  const { listen: at = {}, admin, store = 'noxone.db', engineUrl, ...config } = JSON.parse(fs.readFileSync(file, 'utf8'));
  const known = ['origin', 'upstream', 'protect', 'rules', 'name', 'mode', 'bodyLimit', 'timeoutMs'];
  const unknown = Object.keys(config).filter((k) => !known.includes(k));
  if (unknown.length) throw new Error(`Unknown setting in ${file}: ${unknown.join(', ')}`);
  const { sqliteStore } = await import('./sqlite-store.js');
  const gateway = createGateway({
    ...config, secret: process.env.NOXONE_SECRET, store: sqliteStore(store),
    engine: engineUrl ? { url: engineUrl, key: process.env.NOXONE_API_KEY } : undefined,
  });
  const port = Number(process.env.PORT ?? at.port ?? 3000);
  const adminApp = admin && gateway.adminApp(process.env.NOXONE_ADMIN_KEY);
  await listen(gateway.app, port, at.host ?? '127.0.0.1');
  if (adminApp) await listen(adminApp, admin.port ?? 3001, admin.host ?? '127.0.0.1');
  console.log(`NoxOne gateway for ${config.upstream} on port ${port}. Open ${config.origin}`);
} catch (err) {
  console.error(`noxone-gateway: ${err.message}`);
  process.exit(1);
}
