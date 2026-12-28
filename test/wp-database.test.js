import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import { shownName, uploadFields } from '../src/scan/wp-database.js';
import { dockerMissing } from './fixtures/sshd/container.js';
import { PASSWORD, caps, config, form, page, posts, startStack, tables, text, upload, user } from './fixtures/wp/database.js';

test('upload fields of form widgets; broken settings are not read', () => {
  assert.deepEqual(uploadFields(form(upload({ required: 'true', file_types: 'jpg,<b>', file_sizes: 5 }), upload())), [
    { required: true, types: 'jpg,b', size: 5 },
    { required: false, types: '', size: null },
  ]);
  assert.deepEqual(uploadFields(form()), []);
  assert.equal(uploadFields('[{"elType":'), null);
  assert.deepEqual(uploadFields('null'), []);
  assert.equal(shownName('boss@corp.example'), 'bo...');
  assert.equal(shownName('a\u001bb'), 'a?b');
});

const SHOP = '/var/www/shop/public_html';
const NET = '/var/www/net/public_html';
const ODD = '/var/www/odd/public_html';
const HOME = '/home/customer';
const TYPED = `${HOME}/www/typed.example.com/public_html`;
const elementor = (version) => ({ elementor: ['Elementor', '3.30.0'], 'elementor-pro': ['Elementor Pro', version] });
const P = 'Xy9__';

describe('administrators and upload forms in MariaDB', { skip: dockerMissing }, () => {
  let stack, serverId;

  before(async () => {
    stack = await startStack({
      name: 'wpdb',
      image: 'mariadb:11',
      client: 'mariadb',
      env: ['MARIADB_ROOT_PASSWORD=smtest-root'],
      add: {
        tag: 'smtest-wpdb-sshd',
        run: 'apt-get update && apt-get install -y --no-install-recommends mariadb-client && rm -rf /var/lib/apt/lists/* && useradd -m -d /home/customer -s /bin/sh customer && echo customer:smtest-pw | chpasswd',
      },
    });
    stack.create(
      'shop',
      `${tables('wp_')}
      ${user('wp_', 1, 'owner', caps('administrator'))}
      ${user('wp_', 2, 'boss@corp.example', caps('administrator'))}
      ${user('wp_', 3, 'administrator', caps('subscriber'))}
      ${user('wp_', 4, 'almost', caps('not_administrator'))}
      ${user('wp_', 5, 'bob', caps('editor'))}
      ${user('wp_', 6, 'direct', caps('subscriber', 'manage_options'))}
      ${user('wp_', 7, 'leaving', caps('administrator'))}
      ${page('wp_', 10, 'Jobs <script>x</script> ask hr@secret.example', form(upload({ file_types: 'pdf,docx', file_sizes: 4 })))}
      ${page('wp_', 11, 'Footer form', form(upload({ required: 'true' })), { type: 'elementor_library' })}
      ${page('wp_', 12, 'Popup', form(upload()), { type: 'elementor_library' })}
      ${page('wp_', 13, 'Draft only', form(upload()), { status: 'draft' })}
      ${page('wp_', 14, 'Old copy', form(upload()), { type: 'revision' })}
      ${page('wp_', 15, 'Broken', '[{"x":{"field_type":"upload"')}
      ${page('wp_', 16, 'No upload', form())}`,
    );
    stack.create(
      'net',
      `${tables(P)}
      CREATE TABLE ${P}blogs (blog_id bigint PRIMARY KEY);
      CREATE TABLE ${P}sitemeta (meta_key varchar(255), meta_value longtext);
      INSERT INTO ${P}blogs VALUES (1), (2);
      INSERT INTO ${P}sitemeta VALUES ('site_admins', ${text('a:1:{i:0;s:5:"super";}')});
      ${user(P, 1, 'super', caps('subscriber'))}
      ${user(P, 2, 'blogboss', caps('administrator'), { key: `${P}2_capabilities` })}
      ${user(P, 3, 'sup', caps('subscriber'))}
      ${user(P, 4, 'other-install', caps('administrator'), { key: 'wp_capabilities' })}
      ${posts(`${P}2_`)}
      ${page(`${P}2_`, 20, 'Upload on the second site', form(upload()))}`,
    );
    stack.create('typed', `${tables('wp_')} ${user('wp_', 1, 'hosted', caps('administrator'))}`);
    await stack.site(SHOP, config('shop'), elementor('4.2.1'));
    await stack.site(NET, config('net', { prefix: P }), { ...elementor('4.2.2'), 'contact-form-7': ['Contact Form 7', '6.0'] });
    await stack.site(ODD, config('shop', { prefix: 'wp-x' }));
    await stack.site(TYPED, config('typed', { password: 'an-old-wrong-one' }));
    await stack.sshd.inside(`chown -R customer: ${HOME}`);
    serverId = stack.addServer('box');
  });
  after(() => stack?.remove());

  const checksums = () =>
    ['shop', 'net', 'typed']
      .map((db) => {
        const names = stack.sql(`SHOW TABLES FROM ${db}`).trim().split('\n');
        return stack.sql(`CHECKSUM TABLE ${names.map((t) => `${db}.${t}`).join(', ')}`);
      })
      .join('');
  const names = (list) => list.map((f) => f.title.replace(/ \(made .*/, '')).sort();
  let first;

  test('the first check lists the administrators and the upload forms, and changes nothing', async () => {
    const before = [checksums(), await stack.files('/var/www')];
    stack.sql("SET GLOBAL log_output = 'TABLE'; TRUNCATE mysql.general_log; SET GLOBAL general_log = 1");
    first = await stack.scan(serverId);
    stack.sql('SET GLOBAL general_log = 0');
    const sent = stack
      .sql("SELECT argument FROM mysql.general_log WHERE user_host LIKE '%[shop]%' OR user_host LIKE '%[net]%'")
      .split('\n')
      .filter(Boolean);
    assert.ok(sent.some((line) => /SET SESSION max_statement_time=20/.test(line)), sent.slice(0, 20).join('\n'));
    assert.ok(sent.some((line) => /START TRANSACTION READ ONLY/.test(line)));
    const writes = stack.sql(
      `SELECT command_type, argument FROM mysql.general_log WHERE command_type = 'Query' AND (user_host LIKE '%[shop]%' OR user_host LIKE '%[net]%')
       AND argument NOT REGEXP '^(/\\\\*[M!0-9 ]*)?(SELECT|SET|START TRANSACTION READ ONLY)'`,
    );
    assert.equal(writes, '');
    assert.deepEqual([checksums(), await stack.files('/var/www')], before);

    const { of, found, missed } = first;
    assert.equal(of('wp:admin:new:').length, 0);
    const [shop] = of(`wp:admins:${SHOP}`);
    assert.equal(shop.title, 'Administrators of this site: 4');
    assert.equal(shop.severity, 'info');
    assert.deepEqual(shop.evidence.split('\n').map((l) => l.split(',')[0]), ['owner', 'bo...', 'direct', 'leaving']);
    const [net] = of(`wp:admins:${NET}`);
    assert.deepEqual(net.evidence.split('\n'), ['super, made 2020-03-04, network administrator', 'blogboss, made 2020-03-04']);

    const [forms] = of(`wp:forms:${SHOP}`);
    assert.equal(forms.severity, 'high');
    assert.match(forms.why, /CVE-2026-32475.*optional upload fields/);
    assert.match(forms.evidence, /Page "Jobs <script>x<\/script> ask \[address\]" \(post 10\): upload field, optional, allowed types: pdf,docx, largest file: 4 MB/);
    assert.match(forms.evidence, /"Footer form" \(post 11\): upload field, required/);
    assert.match(forms.evidence, /"Popup" \(post 12\)/);
    assert.doesNotMatch(forms.evidence, /Draft|Old copy|Broken|No upload/);
    const [second] = of(`wp:forms:${NET}`);
    assert.equal(second.severity, 'medium');
    assert.match(second.evidence, /"Upload on the second site" \(post 20, blog 2\)/);

    assert.match(missed, new RegExp(`${SHOP}: the form settings of post 15 could not be read`));
    assert.match(missed, new RegExp(`${NET}: upload fields of other form plugins`));
    assert.match(missed, new RegExp(`${ODD}: the administrators and forms were not checked: wp-config.php holds no plain table prefix\\.`));
    // Its login in wp-config.php is wrong and nothing is saved for this server.
    assert.match(missed, new RegExp(`${TYPED}: the administrators and forms were not checked`));
    assert.ok(!found.some((f) => f.category === 'compromise' && f.where_at === SHOP));

    const { page: shown, json } = await stack.output(first.id);
    assert.match(shown, /No signs of a break-in were found by these checks\. That is not a proof\./);
    assert.match(json.whatToDo.note, /That is not a proof/);
    assert.ok(json.whatToDo.missed.some((line) => line.includes(ODD)));
  });

  test('a new administrator stays reported until it is marked as known', async () => {
    stack.sql(`USE shop; SET SESSION sql_mode = '';
      ${user('wp_', 8, 'eve', caps('administrator'), { registered: new Date(Date.now() + 1000).toISOString().slice(0, 19).replace('T', ' ') })}
      ${user('wp_', 9, 'ghost', caps('administrator'), { registered: '0000-00-00 00:00:00' })}
      UPDATE wp_usermeta SET meta_value = ${text(caps('administrator'))} WHERE user_id = 5;
      DELETE FROM wp_usermeta WHERE user_id = 7;`);
    const second = await stack.scan(serverId);
    const fresh = second.of('wp:admin:new:');
    assert.deepEqual(names(fresh), ['New administrator: eve', 'New administrator: ghost', 'bob became an administrator']);
    assert.ok(fresh.every((f) => f.severity === 'high' && f.category === 'compromise' && /Did you make this account\?/.test(f.why)));
    const by = (word) => fresh.find((f) => f.title.includes(word));
    assert.match(by('eve').why, /made after the last check/);
    assert.match(by('ghost').why, /not possible \(0000-00-00 or in the future\)/);
    assert.match(by('bob').why, /older account/);
    assert.match(by('eve').evidence, /^Name: eve\nAccount made: 20\d\d-\d\d-\d\d$/);
    assert.equal(second.of(`wp:admin:gone:${SHOP}`)[0].evidence, 'leaving');
    assert.equal(second.of('wp:admins:').length, 0);

    const { page: shown, html, json } = await stack.output(second.id);
    assert.match(shown, /What to do now/);
    assert.match(shown, /Do not only delete the file or account/);
    assert.match(html, /What to do now/);
    assert.equal(json.whatToDo.steps.length, 7);
    assert.ok(shown.includes(`action="/checks/findings/${by('eve').id}/known"`));

    const marked = await stack.web().post(`/checks/findings/${by('eve').id}/known`);
    assert.equal(marked.status, 303);
    assert.equal((await stack.web().post(`/checks/findings/${second.of(`wp:forms:${SHOP}`)[0].id}/known`)).status, 404);
    const after = await stack.web().get(`/checks/scans/${second.id}`);
    assert.match(await after.text(), /Marked as known\./);

    const third = await stack.scan(serverId);
    assert.deepEqual(names(third.of('wp:admin:new:')), ['New administrator: ghost', 'bob became an administrator']);
    assert.equal(third.of('wp:admin:gone:').length, 0);

    // A check that cannot read the list keeps it as it was.
    stack.sql("RENAME TABLE shop.wp_usermeta TO shop.hidden");
    const fourth = await stack.scan(serverId);
    stack.sql("RENAME TABLE shop.hidden TO shop.wp_usermeta");
    assert.equal(fourth.of('wp:admin:').filter((f) => f.where_at === SHOP).length, 0);
    assert.match(fourth.missed, new RegExp(`${SHOP}: the list of administrators could not be read`));
    const fifth = await stack.scan(serverId);
    assert.deepEqual(names(fifth.of('wp:admin:new:')), ['New administrator: ghost', 'bob became an administrator']);
  });

  test('shared hosting: a saved login goes first, and the list goes with the server', async () => {
    const id = stack.addServer('shared', {
      username: 'customer',
      password: 'smtest-pw',
      info: { shared: true, siteFolders: [{ root: TYPED }] },
    });
    const { db, app } = stack.web();
    db.prepare('INSERT INTO site_databases (server_id, database_id, folder, db_name, host) VALUES (?, ?, ?, ?, ?)').run(
      id,
      'mysql:site:typed',
      TYPED,
      'typed',
      'db',
    );
    assert.deepEqual(app.locals.logins.save(id, 'mysql:site:typed', { username: 'typed', password: PASSWORD }), {});
    const before = await stack.files(HOME);
    const result = await stack.scan(id, 'typed.example.com');
    assert.equal(result.of(`wp:admins:${TYPED}`)[0].evidence, 'hosted, made 2020-03-04');
    assert.doesNotMatch(result.missed, /administrators/);
    assert.equal(await stack.files(HOME), before);
    await stack.output(result.id);
    const count = () => db.prepare('SELECT COUNT(*) AS n FROM wp_admins WHERE server_id = ?').get(id).n;
    assert.equal(count(), 1);
    db.prepare('DELETE FROM servers WHERE id = ?').run(id);
    assert.equal(count(), 0);
  });
});
