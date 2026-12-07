const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { startServer } = require('../admin');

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
  const token = 'super-secret-token';
  const server = await startServer({ port: 0, hostname: '127.0.0.1', token });
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;

  t.after(async () => {
    await new Promise(resolve => server.close(resolve));
    process.chdir(prevCwd);
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  const authHeaders = { Authorization: `Bearer ${token}` };

  // Unauthorized without bearer token
  let res = await fetch(`${baseUrl}/api/services`);
  assert.equal(res.status, 401);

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
  res = await fetch(`${baseUrl}/api/services/app-renamed`, {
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
});
