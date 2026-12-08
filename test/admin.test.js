const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const { startServer, ensureAdminToken } = require('../admin');

test('legacy admin config compatibility keeps token requirement intact', async (t) => {
  const prevCwd = process.cwd();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'proxy-admin-legacy-'));
  fs.writeFileSync(path.join(tmpDir, 'config.json'), JSON.stringify({
    port: 8080,
    adminPort: '3001',
    adminHostname: '',
  }, null, 2));
  process.chdir(tmpDir);
  t.after(() => {
    process.chdir(prevCwd);
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  const provisioned = await ensureAdminToken(null);
  assert.equal(provisioned.generated, true);
  assert.equal(provisioned.persisted, true);
  assert.ok(provisioned.token.length >= 32);

  const saved = JSON.parse(fs.readFileSync(path.join(tmpDir, 'config.json'), 'utf8'));
  assert.equal(saved.adminPassword, provisioned.token);

  // Re-running with the persisted password does not overwrite or regenerate
  const reused = await ensureAdminToken(saved.adminPassword);
  assert.equal(reused.generated, false);
  assert.equal(reused.token, provisioned.token);

  // String port, empty hostname, and normal human passwords (>= 8 chars) work
  const server = await startServer({ port: '0', hostname: '', password: 'my home pass!' });
  await new Promise(resolve => server.close(resolve));
});

test('admin API security, validation, and CRUD workflows', async (t) => {
  const prevCwd = process.cwd();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'proxy-admin-test-'));
  fs.mkdirSync(path.join(tmpDir, 'services'), { recursive: true });
  fs.writeFileSync(path.join(tmpDir, 'config.json'), JSON.stringify({
    port: 8080,
    whitelist: 'ip-whitelist.conf',
    blacklist: 'ip-blacklist.conf',
  }, null, 2));
  fs.writeFileSync(path.join(tmpDir, 'ip-whitelist.conf'), '127.0.0.1\n');
  fs.writeFileSync(path.join(tmpDir, 'ip-blacklist.conf'), '');
  fs.writeFileSync(path.join(tmpDir, 'services', '_defaults.json'), JSON.stringify({
    useTls: false,
    rejectUnauthorized: true,
  }, null, 2));
  fs.writeFileSync(path.join(tmpDir, 'services', 'broken.json'), '{not valid json');

  process.chdir(tmpDir);
  const token = 'test-only-admin-token-fixture-000000';
  await assert.rejects(startServer({ port: 0 }), /requires a password or token/);
  await assert.rejects(startServer({ port: 0, password: 'short' }), /requires a password or token/);
  await assert.rejects(startServer({ port: 0, hostname: '0.0.0.0', token }), /loopback/);
  const server = await startServer({ port: 0, hostname: '127.0.0.1', token, origin: 'https://admin.example.test' });
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  t.after(async () => {
    await new Promise(resolve => server.close(resolve));
    process.chdir(prevCwd);
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  const authHeaders = { Authorization: `Bearer ${token}` };
  function requestWithHost(host, origin) {
    return new Promise((resolve, reject) => {
      const request = http.request(`${baseUrl}/api/config`, {
        method: 'PUT',
        headers: { ...authHeaders, Host: host, Origin: origin, 'Content-Type': 'application/json' },
      }, response => {
        response.resume();
        response.on('end', () => resolve(response.statusCode));
      });
      request.on('error', reject);
      request.end(JSON.stringify({ port: 8080, whitelist: 'ip-whitelist.conf', blacklist: 'ip-blacklist.conf' }));
    });
  }

  assert.equal(await requestWithHost('unrecognized.example.test', 'http://unrecognized.example.test'), 421);
  assert.equal(await requestWithHost('admin.example.test', 'http://admin.example.test'), 403);
  assert.equal(await requestWithHost('admin.example.test', 'https://admin.example.test'), 200);

  const ui = await fetch(baseUrl);
  assert.equal(ui.status, 200);
  assert.match(ui.headers.get('content-security-policy'), /script-src 'self'/);
  assert.match(await ui.text(), /src="\/assets\/admin\.js"/);
  const bundle = await (await fetch(`${baseUrl}/assets/admin.js`)).text();
  assert.match(bundle, /import .* from "\/assets\/vue\.js"/);
  assert.doesNotMatch(bundle, /sessionStorage/);
  const runtime = await fetch(`${baseUrl}/assets/vue.js`);
  assert.equal(runtime.status, 200);
  await runtime.arrayBuffer();

  // Unauthorized without bearer token or session cookie (does not lock out on its own)
  let res = await fetch(`${baseUrl}/api/session`);
  assert.equal(res.status, 401);
  res = await fetch(`${baseUrl}/api/services`);
  assert.equal(res.status, 401);

  // Password login sets HttpOnly SameSite=Strict session cookie and authenticates API calls
  res = await fetch(`${baseUrl}/api/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ password: token }),
  });
  assert.equal(res.status, 200);
  const setCookie = res.headers.get('set-cookie') || '';
  assert.match(setCookie, /reproxy_admin_session=[^;]+;.*HttpOnly; SameSite=Strict/);
  const sessionCookie = setCookie.split(';', 1)[0];

  res = await fetch(`${baseUrl}/api/session`, { headers: { Cookie: sessionCookie } });
  assert.equal(res.status, 200);

  res = await fetch(`${baseUrl}/api/services`, { headers: { Cookie: sessionCookie } });
  assert.equal(res.status, 200);

  // Logout invalidates the session (requires JSON content type like other POST endpoints)
  res = await fetch(`${baseUrl}/api/logout`, {
    method: 'POST',
    headers: { Cookie: sessionCookie, 'Content-Type': 'application/json' },
    body: '{}',
  });
  assert.equal(res.status, 200);
  res = await fetch(`${baseUrl}/api/session`, { headers: { Cookie: sessionCookie } });
  assert.equal(res.status, 401);
  assert.match(res.headers.get('set-cookie') || '', /reproxy_admin_session=;.*Max-Age=0/);

  // List services gracefully skips malformed broken.json and returns _defaults
  res = await fetch(`${baseUrl}/api/services`, { headers: authHeaders });
  assert.equal(res.status, 200);
  const list = await res.json();
  assert.equal(list.length, 1);
  assert.equal(list[0].name, '_defaults');

  // Cross-origin mutation rejected
  res = await fetch(`${baseUrl}/api/services`, {
    method: 'POST',
    headers: { ...authHeaders, 'Content-Type': 'application/json', Origin: 'https://evil.example' },
    body: JSON.stringify({ name: 'app', config: {} }),
  });
  assert.equal(res.status, 403);

  // Non-JSON Content-Type rejected on POST
  res = await fetch(`${baseUrl}/api/services`, {
    method: 'POST',
    headers: { ...authHeaders, 'Content-Type': 'text/plain' },
    body: '{}',
  });
  assert.equal(res.status, 415);

  // Create service
  res = await fetch(`${baseUrl}/api/services`, {
    method: 'POST',
    headers: { ...authHeaders, 'Content-Type': 'application/json' },
    body: JSON.stringify({ name: 'app', config: { proxyHostnames: ['app.local'] } }),
  });
  assert.equal(res.status, 201);

  // Rename service via PUT without duplicating
  res = await fetch(`${baseUrl}/api/services/app`, {
    method: 'PUT',
    headers: { ...authHeaders, 'Content-Type': 'application/json' },
    body: JSON.stringify({ name: 'app-renamed', config: { proxyHostnames: ['app2.local'] } }),
  });
  assert.equal(res.status, 200);
  assert.equal(fs.existsSync(path.join(tmpDir, 'services', 'app.json')), false);
  assert.equal(fs.existsSync(path.join(tmpDir, 'services', 'app-renamed.json')), true);

  // Case-only rename works on both case-insensitive (macOS/Windows) and case-sensitive (Linux) filesystems
  res = await fetch(`${baseUrl}/api/services/app-renamed`, {
    method: 'PUT',
    headers: { ...authHeaders, 'Content-Type': 'application/json' },
    body: JSON.stringify({ name: 'App-Renamed', config: { proxyHostnames: ['app2.local'] } }),
  });
  assert.equal(res.status, 200);
  assert.equal(fs.readdirSync(path.join(tmpDir, 'services')).includes('App-Renamed.json'), true);

  // Protect _defaults from rename and delete, allow update
  res = await fetch(`${baseUrl}/api/services/_defaults`, {
    method: 'PUT',
    headers: { ...authHeaders, 'Content-Type': 'application/json' },
    body: JSON.stringify({ name: 'not-defaults', config: {} }),
  });
  assert.equal(res.status, 403);

  res = await fetch(`${baseUrl}/api/services/_defaults`, {
    method: 'DELETE',
    headers: authHeaders,
  });
  assert.equal(res.status, 403);

  res = await fetch(`${baseUrl}/api/services/_defaults`, {
    method: 'PUT',
    headers: { ...authHeaders, 'Content-Type': 'application/json' },
    body: JSON.stringify({ name: '_defaults', config: { useTls: true } }),
  });
  assert.equal(res.status, 200);

  // Delete service without Content-Type header
  res = await fetch(`${baseUrl}/api/services/App-Renamed`, {
    method: 'DELETE',
    headers: authHeaders,
  });
  assert.equal(res.status, 204);

  // Path traversal rejected in config
  res = await fetch(`${baseUrl}/api/config`, {
    method: 'PUT',
    headers: { ...authHeaders, 'Content-Type': 'application/json' },
    body: JSON.stringify({ whitelist: '../etc/passwd' }),
  });
  assert.equal(res.status, 400);

  // Non-string whitelist content rejected
  res = await fetch(`${baseUrl}/api/whitelist`, {
    method: 'PUT',
    headers: { ...authHeaders, 'Content-Type': 'application/json' },
    body: JSON.stringify({ content: 123 }),
  });
  assert.equal(res.status, 400);

  // Oversized body returns 413
  res = await fetch(`${baseUrl}/api/whitelist`, {
    method: 'PUT',
    headers: { ...authHeaders, 'Content-Type': 'application/json' },
    body: JSON.stringify({ content: 'a'.repeat(1024 * 1024 + 100) }),
  });
  assert.equal(res.status, 413);

  res = await fetch(`${baseUrl}/api/whitelist`, {
    method: 'PUT',
    headers: { ...authHeaders, 'Content-Type': 'application/json' },
    body: JSON.stringify({ content: '2001:db8::/129' }),
  });
  assert.equal(res.status, 400);
  assert.equal(fs.readFileSync('ip-whitelist.conf', 'utf8'), '127.0.0.1\n');

  fs.writeFileSync('keep.conf', '127.0.0.1\n');
  fs.unlinkSync('ip-whitelist.conf');
  fs.symlinkSync('keep.conf', 'ip-whitelist.conf');
  res = await fetch(`${baseUrl}/api/whitelist`, { headers: authHeaders });
  assert.equal(res.status, 400);
  res = await fetch(`${baseUrl}/api/whitelist`, {
    method: 'PUT',
    headers: { ...authHeaders, 'Content-Type': 'application/json' },
    body: JSON.stringify({ content: '2001:db8::/32' }),
  });
  assert.equal(res.status, 400);
  assert.equal(fs.readFileSync('keep.conf', 'utf8'), '127.0.0.1\n');

  const create = () => fetch(`${baseUrl}/api/services`, {
    method: 'POST',
    headers: { ...authHeaders, 'Content-Type': 'application/json' },
    body: JSON.stringify({ name: 'concurrent', config: { enabled: false } }),
  });
  const statuses = (await Promise.all([create(), create()])).map(response => response.status);
  assert.deepEqual(statuses.sort(), [201, 400]);

  for (let i = 0; i < 10; i++) {
    await fetch(`${baseUrl}/api/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: 'wrong-password' }),
    });
  }
  assert.equal((await fetch(`${baseUrl}/api/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ password: 'wrong-password' }),
  })).status, 429);
  assert.equal((await fetch(`${baseUrl}/api/config`, { headers: authHeaders })).status, 200);

  // Service IP list path validation
  res = await fetch(`${baseUrl}/api/services`, {
    method: 'POST',
    headers: { ...authHeaders, 'Content-Type': 'application/json' },
    body: JSON.stringify({ name: 'bad-svc-wl', config: { whitelist: '../outside.conf' } }),
  });
  assert.equal(res.status, 400);

  res = await fetch(`${baseUrl}/api/services`, {
    method: 'POST',
    headers: { ...authHeaders, 'Content-Type': 'application/json' },
    body: JSON.stringify({ name: 'good-svc', config: { whitelist: 'keep.conf' } }),
  });
  assert.equal(res.status, 201);

  res = await fetch(`${baseUrl}/api/services/good-svc`, {
    method: 'PUT',
    headers: { ...authHeaders, 'Content-Type': 'application/json' },
    body: JSON.stringify({ name: 'good-svc', config: { blacklist: '/etc/passwd' } }),
  });
  assert.equal(res.status, 400);

  // Global config validation for port, TLS, and list readability/validity
  res = await fetch(`${baseUrl}/api/config`, {
    method: 'PUT',
    headers: { ...authHeaders, 'Content-Type': 'application/json' },
    body: JSON.stringify({ port: 70000 }),
  });
  assert.equal(res.status, 400);

  res = await fetch(`${baseUrl}/api/config`, {
    method: 'PUT',
    headers: { ...authHeaders, 'Content-Type': 'application/json' },
    body: JSON.stringify({ port: 8080, tls: true, key: 'missing.key', cert: 'missing.crt' }),
  });
  assert.equal(res.status, 400);

  res = await fetch(`${baseUrl}/api/config`, {
    method: 'PUT',
    headers: { ...authHeaders, 'Content-Type': 'application/json' },
    body: JSON.stringify({ port: 8080, whitelist: 'does-not-exist.conf' }),
  });
  assert.equal(res.status, 400);

  fs.writeFileSync('bad-list.conf', 'not-an-ip\n');
  res = await fetch(`${baseUrl}/api/config`, {
    method: 'PUT',
    headers: { ...authHeaders, 'Content-Type': 'application/json' },
    body: JSON.stringify({ port: 8080, whitelist: 'bad-list.conf' }),
  });
  assert.equal(res.status, 400);
});

test('admin login lockout holds under concurrent body-delayed requests', async (t) => {
  const prevCwd = process.cwd();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'proxy-admin-race-'));
  fs.mkdirSync(path.join(tmpDir, 'services'), { recursive: true });
  fs.writeFileSync(path.join(tmpDir, 'config.json'), JSON.stringify({ port: 8080 }, null, 2));
  process.chdir(tmpDir);

  const token = 'test-only-admin-token-fixture-000000';
  const server = await startServer({ port: 0, hostname: '127.0.0.1', token });
  const { port } = server.address();
  t.after(async () => {
    await new Promise(resolve => server.close(resolve));
    process.chdir(prevCwd);
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  function startDelayedLogin(password) {
    return new Promise((resolve, reject) => {
      const req = http.request({
        hostname: '127.0.0.1',
        port,
        path: '/api/login',
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
      }, res => {
        res.resume();
        res.on('end', () => resolve(res.statusCode));
      });
      req.on('error', reject);
      req.write('{"password":');
      setTimeout(() => req.end(`${JSON.stringify(password)}}`), 30);
    });
  }

  // Send 10 wrong passwords + 3 valid passwords concurrently; once 10 failures occur, remaining requests must get 429, not 200.
  const passwords = [...Array(10).fill('wrong-password'), ...Array(3).fill(token)];
  const statuses = await Promise.all(passwords.map(startDelayedLogin));
  assert.equal(statuses.includes(200), false, `Expected lockout to block concurrent guesses, got ${statuses.join(', ')}`);
  assert.ok(statuses.filter(s => s === 429).length >= 4);
});

test('admin rejects dangerous additionalServerOptions and additionalProxyServerOptions overrides', async (t) => {
  const prevCwd = process.cwd();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'proxy-admin-opts-'));
  fs.mkdirSync(path.join(tmpDir, 'services'), { recursive: true });
  fs.writeFileSync(path.join(tmpDir, 'config.json'), JSON.stringify({ port: 8080 }, null, 2));
  process.chdir(tmpDir);

  const token = 'test-only-admin-token-fixture-000000';
  const server = await startServer({ port: 0, hostname: '127.0.0.1', token });
  const baseUrl = `http://127.0.0.1:${server.address().port}`;
  t.after(async () => {
    await new Promise(resolve => server.close(resolve));
    process.chdir(prevCwd);
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  const headers = { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' };
  const badSvc = await fetch(`${baseUrl}/api/services`, {
    method: 'POST',
    headers,
    body: JSON.stringify({
      name: 'override-test',
      config: { enabled: false, additionalServerOptions: { rejectUnauthorized: false } },
    }),
  });
  assert.equal(badSvc.status, 400);

  const badCfg = await fetch(`${baseUrl}/api/config`, {
    method: 'PUT',
    headers,
    body: JSON.stringify({ port: 8080, additionalProxyServerOptions: { handshakeTimeout: 999999 } }),
  });
  assert.equal(badCfg.status, 400);
});
