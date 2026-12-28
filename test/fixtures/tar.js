// Small archives made by hand, so that tests can also make wrong ones.
import { gzipSync } from 'node:zlib';

/** One header block. size may be a number too big to be true. */
export function header({ name, size = 0, type = '0', prefix = '', magic = 'ustar\x0000' }) {
  const block = Buffer.alloc(512);
  block.write(name, 0, 100);
  block.write('0000644\0', 100);
  block.write('0000000\0', 108);
  block.write('0000000\0', 116);
  if (size < 8 ** 11) block.write(`${size.toString(8).padStart(11, '0')}\0`, 124);
  else {
    let left = BigInt(size);
    for (let i = 135; i > 124; i -= 1, left >>= 8n) block[i] = Number(left & 255n);
    block[124] = 0x80;
  }
  block.write('00000000000\0', 136);
  block.write(type, 156);
  block.write(magic, 257, 'latin1');
  block.write(prefix, 345, 155);
  block.fill(' ', 148, 156);
  const sum = block.reduce((total, byte) => total + byte, 0);
  block.write(`${sum.toString(8).padStart(6, '0')}\0 `, 148);
  return block;
}

/** entries: [name] or [{name, data, size, type, prefix}]. A name ending in / is a folder. */
export function tar(entries) {
  const parts = entries.flatMap((entry) => {
    const { name, data = '', type = name.endsWith('/') ? '5' : '0', ...more } = typeof entry === 'string' ? { name: entry } : entry;
    const body = Buffer.from(data);
    const padding = Buffer.alloc((512 - (body.length % 512)) % 512);
    return [header({ name, type, size: body.length, ...more }), body, padding];
  });
  return Buffer.concat([...parts, Buffer.alloc(1024)]);
}

export const tarGz = (entries) => gzipSync(tar(entries));

const zeros = (...fields) => fields.map((field) => `${field}\0`).join('');

/** An archive that describes itself, as this app makes them. */
export function described({ head = {}, items = [['f', '/srv/data', '/srv/data']], facts, containers = '', users = '', files = ['./srv/data/'] } = {}) {
  const manifest = { format: 1, app: 'server-manager', createdAt: '2026-03-04T05:06:07.000Z', ...head };
  return tarGz([
    { name: 'server-manager/manifest.json', data: JSON.stringify(manifest) },
    { name: 'server-manager/facts', data: zeros(...(facts ?? ['', 'box', 'Debian'])) },
    { name: 'server-manager/items', data: zeros(...items.flat()) },
    { name: 'server-manager/containers', data: containers },
    { name: 'server-manager/users', data: users },
    ...files,
  ]);
}
