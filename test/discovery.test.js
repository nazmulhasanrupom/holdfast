import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { DB_KIND_SH, databaseKind } from '../src/db-image.js';
import { loadCrypto } from '../src/crypto.js';
import { openDb } from '../src/db.js';
import { databaseId, discover, discoveryScript, newMarker, parseDiscovery, resetInterrupted } from '../src/discovery.js';

const M = '@@SM-0123456789abcdef';
const output = (sections) =>
  ['login noise', `${M} begin`, ...Object.entries(sections).map(([name, body]) => `\n${M} ${name}\n${body}`), `${M} end`].join(
    '\n',
  );

const DEBIAN = output({
  hostname: 'web-1',
  os: 'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nNAME="Debian GNU/Linux"\nVERSION_ID="12"\nID=debian',
  kernel: '6.1.0-18-amd64',
  arch: 'x86_64',
  virt: 'kvm',
  uptime: '93784.55 180000.00',
  load: '0.15 0.10 0.05 1/234 5678',
  cpu: 'model name\t: AMD EPYC 7003',
  cores: '2',
  memory:
    'MemTotal:        4000000 kB\nMemFree:          500000 kB\nMemAvailable:    3000000 kB\nSwapTotal:       1000000 kB\nSwapFree:         900000 kB',
  disks: [
    'Filesystem     Type     1024-blocks    Used Available Capacity Mounted on',
    'udev           devtmpfs     1974512       0   1974512       0% /dev',
    'tmpfs          tmpfs         400000    1000    399000       1% /run',
    '/dev/vda1      ext4        41000000 9000000  30000000      24% /',
    '/dev/vda1      ext4        41000000 9000000  30000000      24% /var/lib/bind',
    '/dev/vdb       xfs          1000000  500000    500000      50% /mnt/my data',
    'overlay        overlay     41000000 9000000  30000000      24% /var/lib/docker/overlay2/x/merged',
  ].join('\n'),
  ips: '127.0.0.1/8\n203.0.113.10/24\n::1/128\nfe80::1/64\n2001:db8::10/64',
  timezone: 'Europe/Berlin',
  packages: 'apt\n7',
  ports: [
    'State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process',
    'LISTEN 0      511          0.0.0.0:80        0.0.0.0:*    users:(("nginx",pid=900,fd=6),("nginx",pid=901,fd=6))',
    'LISTEN 0      128             [::]:22           [::]:*    users:(("sshd",pid=700,fd=4))',
    'LISTEN 0      4096   127.0.0.53%lo:53        0.0.0.0:*',
  ].join('\n'),
  services: 'nginx.service\nssh.service',
  nginx: '    server_name example.com www.example.com;\n server_name _;\n\tserver_name example.com; # again',
  apache: '    ServerName shop.example.org',
  docker: '27.1.1',
  containers: [
    'db\tpostgres:16-alpine\trunning\t5432/tcp',
    'old-db\tmariadb:11\texited\t',
    'shop_mysql\tregistry.local:5000/library/mysql@sha256:abc\trunning\t3306/tcp',
    'vectors\tpgvector/pgvector:pg16\trunning\t',
    'web\tnginx:alpine\trunning\t0.0.0.0:8080->80/tcp',
  ].join('\n'),
  volumes: 'pgdata\t/var/lib/docker/volumes/pgdata/_data',
  tar: 'tar (GNU tar) 1.34',
  databases: 'mysql\npostgres',
  folders: '/etc\t5120\n/home\t\n/root\t44\n/somewhere\t1',
});

const ALPINE = output({
  hostname: 'tiny',
  os: 'NAME="Alpine Linux"\nID=alpine\nVERSION_ID=3.20.1\nPRETTY_NAME="Alpine Linux v3.20"',
  kernel: '6.6.32-0-virt',
  virt: '',
  uptime: '50.00 20.00',
  cpu: '',
  cores: '1',
  memory: 'MemTotal: 500000 kB\nMemFree: 100000 kB\nBuffers: 10000 kB\nCached: 90000 kB\nSwapTotal: 0 kB',
  disks: [
    'Filesystem           1024-blocks    Used Available Capacity Mounted on',
    'devtmpfs                   10240       0     10240   0% /dev',
    '/dev/sda3                8000000 1000000   7000000  13% /',
    '/dev/loop0                 50000   50000         0 100% /.modloop',
    'shm                       250000       0    250000   0% /dev/shm',
  ].join('\n'),
  ips: '10.0.0.5/24',
  timezone: 'UTC',
  packages: 'apk',
  ports: [
    'Active Internet connections (only servers)',
    'Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name',
    'tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN      812/sshd: /usr/sbin',
    'tcp        0      0 :::22                   :::*                    LISTEN      812/sshd',
    'tcp        0      0 0.0.0.0:8000            0.0.0.0:*               LISTEN      -',
  ].join('\n'),
  services: '',
  tar: 'tar (busybox) 1.36.1',
  folders: '/etc\t300',
});

test('only an image that holds a database is taken for one', () => {
  const kinds = {
    postgres: [
      'postgres', 'postgres:16-alpine', 'library/postgres', 'bitnami/postgresql', 'supabase/postgres:15.1', 'postgis/postgis',
      'timescale/timescaledb', 'timescale/timescaledb-ha', 'pgvector/pgvector:pg16', 'registry.example.com:5000/team/my-postgres:16',
      'registry.example.com:5000/postgres', 'percona/percona-distribution-postgresql', 'gcr.io/x/postgres/16',
    ],
    mysql: [
      'mysql', 'mysql/mysql-server', 'mariadb@sha256:abc', 'percona', 'percona/percona-server', 'bitnami/mariadb-galera',
      'mysql/community-server', 'container-registry.oracle.com/mysql/enterprise-server:8.4',
    ],
    none: [
      'supabase/postgres-meta:v0.84', 'postgrest/postgrest', 'prometheuscommunity/postgres-exporter', 'wrouesnel/postgres_exporter',
      'prom/mysqld-exporter', 'dpage/pgadmin4', 'phpmyadmin/phpmyadmin', 'bitnami/pgbouncer', 'bitnami/pgpool', 'mysql/mysql-router',
      'proxysql/proxysql', 'prodrigestivill/postgres-backup-local', 'eeshugerman/postgres-backup-s3', 'databack/mysql-backup',
      'percona/percona-xtrabackup', 'zalando/postgres-operator', 'percona/pmm-client', 'timescale/promscale', 'percona/pmm-server',
      'postgrest/other', 'redis:7',
    ],
  };
  // The shell function of the restore script must say the same.
  const script = `${DB_KIND_SH}\nfor i; do db_kind "$(printf '%s' "$i" | sed 's/@.*$//; s/:[^/]*$//')"; echo .; done`;
  for (const [kind, images] of Object.entries(kinds)) {
    const want = kind === 'none' ? null : kind;
    for (const image of images) assert.equal(databaseKind(image), want, image);
    const said = execFileSync('sh', ['-c', script, 'sh', ...images], { encoding: 'utf8' }).split('.\n').slice(0, -1);
    assert.deepEqual(said.map((line) => line.trim() || null), images.map(() => want), kind);
  }
});

test('parses a Debian server', () => {
  const info = parseDiscovery(DEBIAN);
  assert.equal(info.complete, true);
  assert.deepEqual(info.os, { name: 'Debian GNU/Linux 12 (bookworm)', version: '12', id: 'debian' });
  assert.equal(info.uptimeSeconds, 93784);
  assert.deepEqual(info.load, [0.15, 0.1, 0.05]);
  assert.deepEqual(info.cpu, { model: 'AMD EPYC 7003', cores: 2 });
  assert.deepEqual(info.memory, { totalKb: 4_000_000, usedKb: 1_000_000 });
  assert.deepEqual(info.swap, { totalKb: 1_000_000, usedKb: 100_000 });
  assert.deepEqual(info.disks.map((d) => d.mount), ['/', '/mnt/my data']);
  assert.deepEqual(info.ips, ['203.0.113.10', '2001:db8::10']);
  assert.deepEqual(info.packages, { manager: 'apt', pending: 7 });
  assert.deepEqual(info.ports, [
    { address: '::', port: 22, process: 'sshd' },
    { address: '127.0.0.53', port: 53, process: null },
    { address: '0.0.0.0', port: 80, process: 'nginx' },
  ]);
  assert.deepEqual(info.services, ['nginx', 'ssh']);
  assert.deepEqual(info.sites.map((s) => `${s.server} ${s.name}`), [
    'nginx example.com',
    'nginx www.example.com',
    'apache shop.example.org',
  ]);
  assert.equal(info.docker, '27.1.1');
  assert.equal(info.containers.length, 5);
  assert.equal(info.gnuTar, true);
  assert.deepEqual(info.candidates.databases.map(databaseId), [
    'mysql:host',
    'postgres:host',
    'postgres:docker:db',
    'mysql:docker:shop_mysql',
    'postgres:docker:vectors',
  ]);
  assert.deepEqual(info.candidates.folders, [
    { path: '/etc', sizeKb: 5120 },
    { path: '/home', sizeKb: null },
    { path: '/root', sizeKb: 44 },
  ]);
  assert.deepEqual(info.candidates.volumes, [{ name: 'pgdata', path: '/var/lib/docker/volumes/pgdata/_data' }]);
});

test('parses an Alpine server with BusyBox tools', () => {
  const info = parseDiscovery(ALPINE, M);
  assert.equal(info.os.name, 'Alpine Linux v3.20');
  assert.equal(info.virt, null);
  assert.equal(info.cpu.model, null);
  assert.equal(info.memory.usedKb, 300_000);
  assert.equal(info.swap, null);
  assert.deepEqual(info.disks, [
    { fs: '/dev/sda3', type: null, sizeKb: 8_000_000, usedKb: 1_000_000, availKb: 7_000_000, mount: '/' },
  ]);
  assert.deepEqual(info.packages, { manager: 'apk', pending: null });
  assert.deepEqual(info.ports, [
    { address: '0.0.0.0', port: 22, process: 'sshd' },
    { address: '::', port: 22, process: 'sshd' },
    { address: '0.0.0.0', port: 8000, process: null },
  ]);
  assert.equal(info.docker, null);
  assert.deepEqual(info.containers, []);
  assert.equal(info.gnuTar, false);
});

test('content cannot fake a section, and cut output is not complete', () => {
  const fake = output({ hostname: 'real\n@@SM-ffff hostname\nfake', kernel: '6.1' });
  assert.equal(parseDiscovery(fake).hostname, 'real');
  assert.equal(parseDiscovery(fake).kernel, '6.1');
  assert.equal(parseDiscovery(`${M} begin\n${M} hostname\nx`).complete, false);
  assert.equal(parseDiscovery('nothing at all').complete, false);
});

test('a device is listed once, under "/" or its shortest mount point', () => {
  const disks = [
    'Filesystem 1024-blocks Used Available Capacity Mounted on',
    '/dev/vda1 1000 500 500 50% /etc/resolv.conf',
    '/dev/vda1 1000 500 500 50% /etc/hosts',
    '/dev/vda1 1000 500 500 50% /',
    '/dev/vdb1 2000 1000 1000 50% /srv/data/copy',
    '/dev/vdb1 2000 1000 1000 50% /data',
  ].join('\n');
  assert.deepEqual(parseDiscovery(output({ disks })).disks.map((d) => d.mount), ['/', '/data']);
});

test('the script runs in a plain POSIX shell and ends', () => {
  const marker = newMarker();
  const text = execFileSync('sh', ['-c', discoveryScript(marker)], { encoding: 'utf8', timeout: 90_000 });
  const info = parseDiscovery(text, marker);
  assert.equal(info.complete, true);
  assert.ok(info.kernel && info.hostname && info.memory.totalKb > 0);
});

test('a failed read keeps the old facts, and a restart resets unfinished rows', async (t) => {
  const dataDir = mkdtempSync(path.join(tmpdir(), 'sm-disc-'));
  const db = openDb(dataDir);
  t.after(() => {
    db.close();
    rmSync(dataDir, { recursive: true, force: true });
  });
  const crypto = loadCrypto(dataDir);
  db.prepare(
    `INSERT INTO servers (name, host, port, username, auth_type, secret_enc, info, info_state, created_at)
     VALUES ('a', '127.0.0.1', 1, 'root', 'password', ?, '{"old":1}', 'running', 0)`,
  ).run(crypto.encrypt('{"password":"x"}'));
  const row = () => db.prepare('SELECT * FROM servers').get();

  resetInterrupted(db);
  assert.equal(row().info_state, 'error');
  assert.equal(row().info_error, 'The app restarted. Refresh to try again.');

  const context = { db, crypto };
  const one = discover(context, row().id);
  assert.equal(row().info_state, 'running');
  assert.equal(discover(context, row().id), one);
  await one;
  assert.equal(row().info_state, 'error');
  assert.match(row().info_error, /Connection refused/);
  assert.equal(row().info, '{"old":1}');
  await discover(context, 999);
});
