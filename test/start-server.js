// Runs the demo, or another server script, on a free port, so tests never touch one you have open.
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import net from 'node:net';
import { fileURLToPath } from 'node:url';

export async function startServer(env = {}, script = fileURLToPath(new URL('../demo/server.js', import.meta.url))) {
  const probe = net.createServer().listen(0, '127.0.0.1');
  await once(probe, 'listening');
  const { port } = probe.address();
  probe.close();
  await once(probe, 'close');
  const child = spawn(process.execPath, [script], {
    env: { ...process.env, ENGINE_URL: '', MODE: 'enforce', ...env, PORT: String(port) }, stdio: ['ignore', 'pipe', 'inherit'],
  });
  await Promise.race([
    once(child.stdout, 'data'),
    once(child, 'exit').then(() => { throw new Error('Server did not start'); }),
  ]);
  child.stdout.resume();
  return { url: `http://localhost:${port}`, stop: () => child.kill() };
}
