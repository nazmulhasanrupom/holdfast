// The database users on the restore page and in the backup check, through the app and SSH.
import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import { startApp } from './fixtures/app.js';
import { PASSWORD, lit, query, within } from './fixtures/mysql.js';
import { dockerMissing, startSshd } from './fixtures/sshd/container.js';

const ID = 'mysql:host';
const ODD = '<script>x</script>';
const hex = (text) => Buffer.from(text).toString('hex');
const value = (user, host, database = ID) => [database, user, host].map(hex).join('.');
const escaped = (text) => text.replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/'/g, '&#39;');

describe('database users on the pages', { skip: dockerMissing, timeout: 600_000 }, () => {
  let sshd, web, serverId, backup, page;
  const originals = {};
  const logged = [];
  const sql = (text) => sshd.inside(`echo ${Buffer.from(text).toString('base64')} | base64 -d | mariadb -N`);
  const signIn = (user, password) => query(sshd.name, 'SELECT COUNT(*) FROM shop.notes;', { user, password, tcp: true });

  before(async () => {
    for (const name of ['log', 'error', 'warn']) {
      originals[name] = console[name];
      console[name] = (...args) => logged.push(args.join(' '));
    }
    // The image of the tests of database logins.
    sshd = await startSshd([], {
      tag: 'smtest-db-sshd',
      run: `apt-get update && apt-get install -y --no-install-recommends mariadb-server postgresql \\
        && rm -rf /var/lib/apt/lists/* && useradd -r psaadm && useradd -r diradmin`,
    });
    await sshd.inside('service mariadb start >/dev/null && mkdir -p /srv/site && echo page >/srv/site/index');
    await sql(`CREATE DATABASE shop; CREATE TABLE shop.notes (id int);
      CREATE USER app@'%' IDENTIFIED BY ${lit(PASSWORD)}; GRANT ALL ON shop.* TO app@'%';
      CREATE USER ${lit(ODD)}@'%' IDENTIFIED BY 'odd pw'; GRANT SELECT ON shop.* TO ${lit(ODD)}@'%';
      CREATE USER keeper@localhost IDENTIFIED BY 'keeper pw'; GRANT ALL ON *.* TO keeper@localhost WITH GRANT OPTION;`);
    web = await startApp();
    serverId = web.addServer({ name: 'db box', password: 'smtest-root-pw', port: sshd.port });
    web.app.locals.logins.save(serverId, ID, { username: 'keeper', password: 'keeper pw' });
    web.db
      .prepare('INSERT INTO backup_settings (server_id, selection) VALUES (?, ?)')
      .run(serverId, JSON.stringify({ folders: ['/srv/site'], volumes: [], databases: [ID] }));
    const started = web.backups.startBackup(serverId);
    await within(web.backups.wait(serverId), 'the backup');
    backup = web.db.prepare('SELECT * FROM backups WHERE id = ?').get(started.id);
    assert.deepEqual([backup.state, backup.problems], ['done', null], backup.error);
    page = `/servers/${serverId}/backups/${backup.id}/restore`;
  });
  after(() => {
    web?.stop();
    sshd?.remove();
    Object.assign(console, originals);
  });

  /** Looks at the server again, then the page. */
  async function looked() {
    assert.equal((await web.get(`${page}?check=1`)).status, 303);
    await within(web.restores.checkOf(serverId).done, 'the check');
    return (await web.get(page)).text();
  }
  const box = (user, host) => `name="replace" value="${value(user, host)}"`;

  test('the restore page offers to replace the users that are on the server, by name only', async () => {
    const html = await looked();
    for (const [user, host] of [['app', '%'], [ODD, '%']]) assert.ok(html.includes(box(user, host)), html);
    assert.ok(html.includes(`Replace ${escaped("'app'@'%'")} with the one from the backup`), html);
    assert.ok(!html.includes(ODD) && html.includes(escaped(ODD)));
    assert.ok(!html.includes(box('keeper', 'localhost')), html);
    assert.ok(html.includes(`${escaped("'keeper'@'localhost'")} is kept, because Holdfast logs in with it.`), html);
    assert.ok(!html.includes('checked><!--') && !html.includes(`${box('app', '%')} checked`));
    const hashes = (await sql("SELECT SUBSTR(authentication_string, 2) FROM mysql.user WHERE User = 'app';")).trim();
    for (const secret of [PASSWORD, 'keeper pw', hashes]) assert.ok(!html.includes(secret) && !logged.join('\n').includes(secret));
  });

  test('a ticked user is replaced, one not ticked is kept, a foreign name is refused', async () => {
    await sql(`ALTER USER app@'%' IDENTIFIED BY 'on the server'; ALTER USER ${lit(ODD)}@'%' IDENTIFIED BY 'odd server';`);
    const form = (...replace) => [['database', ID], ['mode', 'inplace'], ['confirm', 'db box'], ...replace.map((v) => ['replace', v])];

    for (const foreign of [value('root', 'localhost'), value('nobody', '%')]) {
      const refused = await web.post(page, form(value('app', '%'), foreign));
      assert.equal(refused.status, 400);
      const html = await refused.text();
      assert.match(html, /An item in the form is not in this backup/);
      assert.ok(html.includes(`${box('app', '%')} checked`), html);
    }
    assert.equal(web.db.prepare('SELECT COUNT(*) AS n FROM restores').get().n, 0);

    // A tick for a database that is not restored means nothing.
    const posted = await web.post(page, form(value('app', '%'), value('app', '%', 'mysql:docker:elsewhere'), 'nonsense'));
    assert.equal(posted.status, 303);
    await within(web.restores.wait(serverId), 'the restore');
    const row = web.db.prepare('SELECT * FROM restores ORDER BY id DESC').get();
    assert.deepEqual([row.state, row.problems], ['done', null], row.error);
    assert.deepEqual(JSON.parse(row.items).replaceUsers, [{ database: ID, user: 'app', host: '%' }]);
    assert.equal(await signIn('app', PASSWORD), '0');
    assert.equal(await signIn(ODD, 'odd server'), '0');
    await assert.rejects(signIn(ODD, 'odd pw'), /1045/);
  });

  test('a missing user is shown as made, and a server that cannot be looked at as keeping users', async () => {
    await sql("DROP USER app@'%';");
    const without = await looked();
    assert.ok(!without.includes(box('app', '%')));
    assert.ok(without.includes(`${escaped("'app'@'%'")} is not on the server, so it is made`), without);

    web.db.prepare('UPDATE servers SET port = 1 WHERE id = ?').run(serverId);
    const unread = await looked();
    web.db.prepare('UPDATE servers SET port = ? WHERE id = ?').run(sshd.port, serverId);
    assert.ok(!unread.includes('name="replace"'));
    assert.match(unread, /is kept, with its password and rights of this server\. The users on this server were not looked at\./);
  });

  test('an old backup says before the restore that the users have to be made by hand', async () => {
    const manifest = JSON.parse(backup.manifest);
    delete manifest.databaseUsers;
    const save = (text) => web.db.prepare('UPDATE backups SET manifest = ? WHERE id = ?').run(text, backup.id);
    save(JSON.stringify(manifest));
    const html = await (await web.get(page)).text();
    save(backup.manifest);
    assert.ok(html.includes('This backup has no database users. Create them by hand. Databases: MySQL on the server.'), html);
    assert.ok(!html.includes('name="replace"'));
  });

  test('the backup check says when the login can save only its own user', async () => {
    const check = async () => {
      const preflight = web.app.locals.preflight;
      assert.deepEqual(preflight.start(serverId, { changed: true }), {});
      await within(preflight.wait(serverId), 'the backup check');
      const { result } = preflight.state(serverId);
      return { result, line: result.lines.find((l) => l.title === 'MySQL or MariaDB on the server') };
    };
    assert.equal((await check()).line.status, 'ok');

    // Root now asks for a password, so only the saved login is left.
    await sql(`CREATE USER own@localhost IDENTIFIED BY 'own pw'; GRANT ALL ON shop.* TO own@localhost;
      ALTER USER root@localhost IDENTIFIED BY 'changed';`);
    web.app.locals.logins.save(serverId, ID, { username: 'own', password: 'own pw' });
    const { result, line } = await check();
    assert.equal(line.status, 'warning', line.what);
    assert.equal(
      line.what,
      "The login works, but it may not read all databases. This login sees only its own database user. The backup saves only 'own'@'localhost'.",
    );
    assert.equal(result.problems, 0, JSON.stringify(result.lines));
  });
});
