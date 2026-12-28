// How the scripts of the WordPress check begin, and how their records come back.
import { randomBytes } from 'node:crypto';
import { asRoot, shellQuote, stream, sudoPassword } from '../ssh.js';

const OUTPUT_BYTES = 16 * 1024 * 1024;

const failed = (message) => Object.assign(new Error(message), { expose: true });

// What the scripts begin with. Each record ends with a NUL, and begins with a mark that the files on
// the server cannot know.
export const head = (mark, seconds) => `renice -n 19 -p $$ >/dev/null 2>&1
ionice -c 3 -p $$ >/dev/null 2>&1
M=${shellQuote(mark)}
END=$(($(date +%s) + ${Number(seconds)}))
late() { [ "$(date +%s)" -ge "$END" ]; }
rec() { printf '%s %s' "$M" "$1"; shift; for a do printf '\\t%s' "$a"; done; printf '\\0'; }
limit() { if command -v timeout >/dev/null 2>&1; then echo "timeout $1"; fi; }
NL='
'
`;

/** inside <path>: status 0 when the path is below one of these folders. */
export const insideScript = (allowed) => `ALLOWED=${shellQuote(allowed.join('\n'))}
inside() {
  old=$IFS; IFS=$NL; ok=1
  for a in $ALLOWED; do case $1 in "$a"/*) ok=0 ;; esac; done
  IFS=$old; return $ok
}
`;

/** The records of a run: { kind, take(n) } where the last field may hold tabs. */
export function readRecords(output, mark) {
  const start = `${mark} `;
  return output
    .split('\0')
    .flatMap((chunk) => {
      const at = chunk.indexOf(start);
      if (at < 0) return [];
      const [kind, ...fields] = chunk.slice(at + start.length).split('\t');
      const take = (n) => (fields.length > n ? [...fields.slice(0, n - 1), fields.slice(n - 1).join('\t')] : fields);
      return [{ kind, take }];
    });
}

/** Runs one script to its end, or to its time limit: what is complete is used. data: its stdin. */
export async function records(conn, access, make, { signal, seconds, data = null }) {
  const mark = `holdfast-${randomBytes(12).toString('hex')}`;
  const job = await stream(conn, asRoot(access, make(mark), sudoPassword(conn), data?.(mark) ?? ''));
  const stop = () => job.abort();
  signal?.addEventListener('abort', stop, { once: true });
  const timer = setTimeout(stop, (seconds + 20) * 1000);
  try {
    if (signal?.aborted) stop();
    const chunks = [];
    let size = 0;
    job.stdout.on('data', (chunk) => {
      size += chunk.length;
      if (size > OUTPUT_BYTES) stop();
      else chunks.push(chunk);
    });
    try {
      await job.exit;
    } catch (error) {
      if (error.kind !== 'aborted') throw failed(error.message);
    }
    signal?.throwIfAborted();
    return readRecords(Buffer.concat(chunks).toString('utf8'), mark);
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener('abort', stop);
  }
}
