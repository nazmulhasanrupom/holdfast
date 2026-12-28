import { execFile, spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import net from 'node:net';
import { promisify } from 'node:util';

const exec = promisify(execFile);
const IMAGE = 'smtest-sshd';

export const dockerMissing =
  spawnSync('docker', ['version', '--format', '{{.Server.Version}}'], { timeout: 20_000 }).status === 0
    ? false
    : 'Docker is not available, so the real sshd tests are skipped.';

const banner = (port) =>
  new Promise((resolve) => {
    const socket = net.connect(port, '127.0.0.1');
    const finish = (ok) => {
      socket.destroy();
      resolve(ok);
    };
    socket.setTimeout(1000, () => finish(false));
    socket.once('data', (data) => finish(String(data).startsWith('SSH-')));
    socket.once('error', () => finish(false));
    socket.once('close', () => finish(false));
  });

/**
 * Builds the image and starts one container on a random local port. Call remove() when done.
 * add is {tag, run, more}: one more layer on the image, for a test that needs more on the server.
 * more is further Dockerfile lines.
 */
export async function startSshd(options = [], add = null) {
  await exec('docker', ['build', '-q', '-t', IMAGE, import.meta.dirname], { timeout: 540_000 });
  if (add) {
    const build = exec('docker', ['build', '-q', '-t', add.tag, '-'], { timeout: 540_000 });
    build.child.stdin.end(`FROM ${IMAGE}\nRUN ${add.run}\n${add.more ?? ''}\n`);
    await build;
  }
  const name = `smtest-${randomBytes(6).toString('hex')}`;
  const remove = () => {
    spawnSync('docker', ['rm', '-f', name], { timeout: 60_000 });
    process.removeListener('exit', remove);
  };
  process.on('exit', remove);
  try {
    await exec('docker', ['run', '-d', '--rm', '--name', name, '-p', '127.0.0.1::22', ...options, add?.tag ?? IMAGE]);
    const { stdout } = await exec('docker', ['port', name, '22/tcp']);
    const port = Number(stdout.split('\n')[0].split(':').at(-1));
    const inside = async (script) => (await exec('docker', ['exec', name, 'sh', '-c', script])).stdout;
    const ready = async () => {
      for (let i = 0; i < 100; i += 1) {
        if (await banner(port)) return;
        await new Promise((resolve) => setTimeout(resolve, 100));
      }
      throw new Error('The test sshd did not start');
    };
    await ready();
    return { name, port, inside, ready, remove };
  } catch (error) {
    remove();
    throw error;
  }
}
