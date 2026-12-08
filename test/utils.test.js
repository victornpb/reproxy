const test = require('node:test');
const assert = require('node:assert/strict');
const {
  LogFlag,
  hostnameRegex,
  ipMatch,
  createIpMatcher,
  normalizeIp,
  getHeaders,
  findService,
  formatString,
  parseCookies,
  objectDefaults,
} = require('../utils');

test('setting log level to zero disables every flag', () => {
  const log = LogFlag();
  log.setLevel(log.levels.INFO);
  assert.equal(log.ERROR, true);
  assert.equal(log.INFO, true);
  log.setLevel(0);
  assert.equal(log.currentLevel, 0);
  assert.ok(Object.keys(log.levels).every(name => !log[name]));
});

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

test('exact routes override wildcard matches and ambiguous routes fail closed', () => {
  const services = new Map([
    ['wildcard', { proxyHostnames: ['**.example.com', 'a*.example.com'] }],
    ['narrow', { proxyHostnames: ['*.example.com'] }],
    ['exact', { proxyHostnames: ['app.example.com'] }],
  ]);
  assert.equal(findService(services, 'app.example.com'), services.get('exact'));
  assert.equal(findService(services, 'other.example.com'), null);
  assert.equal(findService(services, 'two.labels.example.com'), services.get('wildcard'));
  services.set('duplicate', { proxyHostnames: ['APP.example.com'], enabled: false });
  assert.equal(findService(services, 'app.example.com'), null);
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

test('IP policy handles canonical IPv6, IPv4-mapped peers, and malformed configuration', () => {
  const allowed = createIpMatcher(['2001:db8::/32', '192.0.2.0/24']);
  assert.equal(allowed(normalizeIp('2001:0DB8::A')), true);
  assert.equal(allowed(normalizeIp('::ffff:c000:0201')), true);
  assert.equal(allowed('2001:db9::a'), false);
  assert.equal(allowed('192.0.3.1'), false);
  assert.equal(normalizeIp('192.0.2.1, 192.0.2.2'), null);
  for (const invalid of [null, 123, '1.2.3.4/', '2001:db8::/129', '192.00.2.1/24']) {
    assert.throws(() => createIpMatcher([invalid]), /valid addresses or CIDR/);
  }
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
