import assert from 'node:assert/strict';
import { after, before, describe, test } from 'node:test';
import { dockerMissing } from './fixtures/sshd/container.js';
import { PASSWORD, caps, config, form, page, startStack, tables, text, upload, user } from './fixtures/wp/database.js';

const SHOP = '/var/www/shop/public_html';
const IMAGE = 'mysql:8.4';

describe('administrators and upload forms in MySQL 8', { skip: dockerMissing }, () => {
  let stack, serverId;

  before(async () => {
    stack = await startStack({
      name: 'wpdb8',
      image: IMAGE,
      client: 'mysql',
      env: ['MYSQL_ROOT_PASSWORD=smtest-root'],
      add: {
        tag: 'smtest-wpdb8-sshd',
        // The real client of MySQL 8, and no other.
        run: 'apt-get update && apt-get install -y --no-install-recommends libncurses6 && rm -rf /var/lib/apt/lists/*',
        more: `COPY --from=${IMAGE} /usr/bin/mysql /usr/bin/mysql`,
      },
    });
    stack.create(
      'shop',
      `${tables('wp_')}
      CREATE TABLE wp_blogs (blog_id bigint PRIMARY KEY);
      CREATE TABLE wp_sitemeta (meta_key varchar(255), meta_value longtext);
      INSERT INTO wp_blogs VALUES (1);
      INSERT INTO wp_sitemeta VALUES ('site_admins', ${text('a:1:{i:0;s:5:"owner";}')});
      ${user('wp_', 1, 'owner', caps('administrator'))}
      ${user('wp_', 2, 'administrator', caps('subscriber'))}
      ${page('wp_', 10, 'Apply "here"\\ now', form(upload({ required: 'true' })))}`,
    );
    await stack.site(SHOP, config('shop'), { 'elementor-pro': ['Elementor Pro', '4.2.1'] });
    serverId = stack.addServer('box8');
  });
  after(() => stack?.remove());

  test('the same answers, read only, with the client of MySQL 8', async () => {
    const before = stack.sql('CHECKSUM TABLE shop.wp_users, shop.wp_usermeta, shop.wp_posts, shop.wp_postmeta');
    stack.sql("SET GLOBAL log_output = 'TABLE'; SET GLOBAL general_log = 1");
    const first = await stack.scan(serverId);
    stack.sql('SET GLOBAL general_log = 0');
    const sent = stack.sql("SELECT CONVERT(argument USING utf8mb4) FROM mysql.general_log WHERE command_type = 'Query' AND user_host LIKE '%[shop]%'");
    assert.match(sent, /max_execution_time=20000/);
    assert.match(sent, /START TRANSACTION READ ONLY/);
    for (const line of sent.split('\n').filter(Boolean)) assert.match(line, /^(\/\*M?![0-9 ]*)?(SELECT|SET|START TRANSACTION READ ONLY)/i);
    assert.equal(stack.sql('CHECKSUM TABLE shop.wp_users, shop.wp_usermeta, shop.wp_posts, shop.wp_postmeta'), before);
    assert.equal(first.of(`wp:admins:${SHOP}`)[0].evidence, 'owner, made 2020-03-04, network administrator');
    const [forms] = first.of(`wp:forms:${SHOP}`);
    assert.equal(forms.severity, 'high');
    assert.match(forms.evidence, /Page "Apply "here"\\ now" \(post 10\): upload field, required/);
    assert.doesNotMatch(first.missed, /administrators|forms/);

    stack.sql(`USE shop; ${user('wp_', 3, 'eve', caps('administrator'))}`);
    const second = await stack.scan(serverId);
    assert.deepEqual(second.of('wp:admin:new:').map((f) => f.title), ['eve became an administrator']);
    await stack.output(second.id);
    assert.ok(!stack.logged.join('\n').includes(PASSWORD));
  });
});
