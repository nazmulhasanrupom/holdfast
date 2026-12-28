import assert from 'node:assert/strict';
import { test } from 'node:test';
import { isBlockedAddress, parseTarget, resolveTarget, sameHost } from '../src/scan/scope.js';

const names = (map) => async (host) => {
  if (!map[host]) throw new Error('ENOTFOUND');
  return map[host].map((address) => ({ address, family: address.includes(':') ? 6 : 4 }));
};

test('reads web addresses and bare host names', () => {
  assert.deepEqual(parseTarget('example.com'), { scheme: 'https', host: 'example.com', port: 443, url: 'https://example.com' });
  assert.deepEqual(parseTarget('HTTP://Example.com:8080/a?b=1'), {
    scheme: 'http',
    host: 'example.com',
    port: 8080,
    url: 'http://example.com:8080',
  });
  assert.equal(parseTarget('https://[2001:db8::1]/').host, '2001:db8::1');
  assert.equal(parseTarget('2001:db8::1').host, '2001:db8::1');
  assert.equal(parseTarget('0x7f.1').host, '127.0.0.1');
  assert.equal(parseTarget('2130706433').host, '127.0.0.1');
});

test('refuses everything else', () => {
  for (const text of [
    '',
    'ftp://example.com',
    'file:///etc/passwd',
    'javascript:alert(1)',
    'http://user:pass@example.com',
    'http://@example.com',
    'user@example.com',
    '10.0.0.0/24',
    'http://10.0.0.0/24',
    'example.com/path',
    'example.com:80',
    'exa mple.com',
    ' example.com',
    'example.com\n',
    'exa\0mple.com',
    '-example.com',
    'https://-oProxyCommand=x',
    'https://a.-b.com',
    'http:\\\\example.com',
    'http://exa%6dple.com',
    '*.example.com',
    'a;id',
    'http://',
    'http://example.com:0',
    'http://example.com:99999',
  ]) {
    assert.throws(() => parseTarget(text), { name: 'ScopeError' }, JSON.stringify(text));
  }
});

test('metadata, link-local and multicast are always blocked', () => {
  for (const ip of [
    '169.254.169.254',
    '169.254.0.1',
    '100.100.100.200',
    '0.0.0.0',
    '224.0.0.1',
    '255.255.255.255',
    '::',
    'fe80::1',
    'fe80::1%eth0',
    'ff02::1',
    'fd00:ec2::254',
    '::ffff:169.254.169.254',
    '::ffff:a9fe:a9fe',
    '64:ff9b::a9fe:a9fe',
    '2002:a9fe:a9fe::1',
    'not an address',
  ]) {
    assert.equal(isBlockedAddress(ip), true, ip);
    assert.equal(isBlockedAddress(ip, { allowPrivate: true }), true, ip);
  }
});

test('loopback and private addresses only for an added server', () => {
  for (const ip of ['127.0.0.1', '10.1.2.3', '172.16.0.1', '192.168.1.1', '100.64.0.1', '::1', 'fd12::1', '::ffff:127.0.0.1', '::ffff:10.0.0.1']) {
    assert.equal(isBlockedAddress(ip), true, ip);
    assert.equal(isBlockedAddress(ip, { allowPrivate: true }), false, ip);
  }
  for (const ip of ['93.184.216.34', '172.32.0.1', '2606:4700::1111', '::ffff:93.184.216.34']) {
    assert.equal(isBlockedAddress(ip), false, ip);
  }
});

test('resolves once to a pinned address', async () => {
  const lookup = names({
    'good.test': ['2606:4700::1111', '93.184.216.34'],
    'mixed.test': ['93.184.216.34', '10.0.0.1'],
    'meta.test': ['169.254.169.254'],
    '0x7f.1': ['127.0.0.1'],
  });
  assert.equal(await resolveTarget('good.test', { lookup }), '93.184.216.34');
  await assert.rejects(resolveTarget('mixed.test', { lookup }), /private address/);
  assert.equal(await resolveTarget('mixed.test', { allowPrivate: true, lookup }), '93.184.216.34');
  await assert.rejects(resolveTarget('meta.test', { allowPrivate: true, lookup }), /reserved/);
  await assert.rejects(resolveTarget('0x7f.1', { lookup }), /private address/);
  await assert.rejects(resolveTarget('gone.test', { lookup }), /could not be found/);
  await assert.rejects(resolveTarget('127.0.0.1', { lookup }), /private address/);
  assert.equal(await resolveTarget('127.0.0.1', { allowPrivate: true }), '127.0.0.1');
  await assert.rejects(resolveTarget('-x', { lookup }), { name: 'ScopeError' });
});

test('knows when a redirect leaves the host', () => {
  const target = { scheme: 'https', host: 'example.com' };
  for (const url of ['/login', 'http://example.com/x', 'https://EXAMPLE.com.:8443/', '//example.com/a']) {
    assert.equal(sameHost(url, target), true, url);
  }
  for (const url of [
    'https://www.example.com/',
    'https://example.com.evil.test/',
    '//evil.test/a',
    'https://example.com@evil.test/',
    'https://u@example.com/',
    'ftp://example.com/',
    'http://[bad',
  ]) {
    assert.equal(sameHost(url, target), false, url);
  }
  assert.equal(sameHost('http://[::1]:81/', { scheme: 'http', host: '::1' }), true);
});
