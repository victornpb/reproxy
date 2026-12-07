const test = require('node:test');
const assert = require('node:assert/strict');
const {
  hostnameRegex,
  ipMatch,
  getHeaders,
  findService,
  formatString,
  parseCookies,
  objectDefaults,
} = require('../utils');

test('hostnameRegex accepts valid hostnames with optional port and rejects injection', () => {
  assert.equal('example.com'.match(hostnameRegex)?.[1], 'example.com');
  assert.equal('sub.example.com:8080'.match(hostnameRegex)?.[1], 'sub.example.com');
  assert.equal('[::1]:8080'.match(hostnameRegex)?.[1], '[::1]');
  assert.equal('"><script>alert(1)</script>.example.com'.match(hostnameRegex), null);
  assert.equal('bad host'.match(hostnameRegex), null);
});

test('findService supports exact, single-label (*), and multi-label (**) wildcards', () => {
  const services = new Map([
    ['exact', { proxyHostnames: ['app.example.com'] }],
    ['single', { proxyHostnames: ['foo.*.example.com'] }],
    ['multi', { proxyHostnames: ['**.wild.example.com'] }],
  ]);

  assert.equal(findService(services, 'app.example.com'), services.get('exact'));
  assert.equal(findService(services, 'APP.EXAMPLE.COM'), services.get('exact'));
  assert.equal(findService(services, 'foo.bar.example.com'), services.get('single'));
  assert.equal(findService(services, 'foo.bar.baz.example.com'), null);
  assert.equal(findService(services, 'a.wild.example.com'), services.get('multi'));
  assert.equal(findService(services, 'a.b.c.wild.example.com'), services.get('multi'));
  assert.equal(findService(services, 'other.example.net'), null);
});

test('getHeaders parses headers and rejects duplicates, bare LF, obs-fold, and spaces before colon', () => {
  assert.deepEqual(getHeaders(['Host: example.com', 'X-Test: 1']), {
    Host: 'example.com',
    'X-Test': '1',
  });
  assert.equal(getHeaders(['Content-Length: 5', 'content-length: 10']), null);
  assert.equal(getHeaders(['X-Foo: bar\nTransfer-Encoding: chunked']), null);
  assert.equal(getHeaders(['Content-Length : 5']), null);
  assert.equal(getHeaders([' obs-fold: value']), null);
  assert.equal(getHeaders(['MalformedHeaderWithoutColon']), null);
});

test('ipMatch matches exact IPs and IPv4 CIDRs safely', () => {
  assert.equal(ipMatch('192.168.1.42', ['192.168.1.0/24']), '192.168.1.0/24');
  assert.equal(ipMatch('10.0.0.1', ['192.168.1.0/24']), false);
  assert.equal(ipMatch('::1', ['::1']), '::1');
  assert.equal(ipMatch('::1', ['0.0.0.0/0']), false);
  assert.equal(ipMatch('127.0.0.1', ['127.0.0.1/99']), false);
});

test('formatString resolves own properties and blocks prototype lookup', () => {
  assert.equal(formatString('Hello %{user.name}!', { user: { name: 'Alice' } }), 'Hello Alice!');
  assert.equal(formatString('Missing %{a.b.c}', {}), 'Missing ');
  assert.equal(formatString('Safe %{constructor.name}', { a: 1 }), 'Safe ');
  assert.equal(formatString('Safe %{__proto__.toString}', { a: 1 }), 'Safe ');
});

test('parseCookies handles standard and compact cookie headers', () => {
  assert.deepEqual(parseCookies('a=1; b=two=three; c=3'), {
    a: '1',
    b: 'two=three',
    c: '3',
  });
  assert.deepEqual(parseCookies('a=1;b=2'), { a: '1', b: '2' });
});

test('objectDefaults merges nested records without mutating inputs', () => {
  const svc = { auth: true, modifiedHeaders: { Host: 'custom' } };
  const def = { auth: false, useTls: false, modifiedHeaders: { Host: 'default', Origin: null } };
  const merged = objectDefaults(svc, def);
  assert.deepEqual(merged, {
    auth: true,
    useTls: false,
    modifiedHeaders: { Host: 'custom', Origin: null },
  });
  assert.equal(svc.useTls, undefined);
  assert.equal(def.modifiedHeaders.Host, 'default');
});
