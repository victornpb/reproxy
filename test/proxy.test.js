const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const net = require('node:net');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { once } = require('node:events');
const { setTimeout: delay } = require('node:timers/promises');

const indexJs = path.resolve(__dirname, '..', 'index.js');

function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, '127.0.0.1', () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
    srv.on('error', reject);
  });
}

function rawRequest(port, chunks) {
  return new Promise((resolve, reject) => {
    let timer;
    const socket = net.connect({ host: '127.0.0.1', port }, () => {
      const list = Array.isArray(chunks) ? chunks : [chunks];
      let idx = 0;
      const sendNext = () => {
        if (idx >= list.length) return;
        socket.write(list[idx++]);
        if (idx < list.length) timer = setTimeout(sendNext, 25);
      };
      sendNext();
    });
    const received = [];
    socket.on('data', chunk => received.push(chunk));
    socket.on('end', () => resolve(Buffer.concat(received).toString('utf8')));
    socket.on('close', () => {
      clearTimeout(timer);
      resolve(Buffer.concat(received).toString('utf8'));
    });
    socket.setTimeout(3500, () => socket.destroy(new Error('Request did not complete')));
    socket.on('error', error => {
      if (error.code !== 'ECONNRESET') reject(error);
    });
  });
}

test('reverse proxy routing, auth, security hardening, and bypass', async (t) => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'proxy-e2e-test-'));
  const servicesDir = path.join(tmpDir, 'services');
  fs.mkdirSync(servicesDir, { recursive: true });

  // Upstream test server that echoes request path and headers as JSON
  const upstream = http.createServer(async (req, res) => {
    const chunks = [];
    try {
      for await (const chunk of req) chunks.push(chunk);
    } catch {
      return;
    }
    const body = JSON.stringify({
      method: req.method,
      url: req.url,
      headers: req.headers,
      body: Buffer.concat(chunks).toString(),
    });
    res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) });
    res.end(body);
  });
  await new Promise(resolve => upstream.listen(0, '127.0.0.1', resolve));
  const upstreamPort = upstream.address().port;
  const proxyPort = await getFreePort();

  fs.writeFileSync(path.join(tmpDir, 'config.json'), JSON.stringify({
    port: proxyPort,
    hostname: '127.0.0.1',
    tls: false,
    adminPort: null,
    headerTimeoutMs: 300,
    requestBodyTimeoutMs: 200,
    authMaxFailures: 3,
    authLockoutMs: 60000,
    logLevel: 0,
  }, null, 2));

  fs.writeFileSync(path.join(servicesDir, '_defaults.json'), JSON.stringify({
    supportedVersions: ['HTTP/1.1'],
    useTls: false,
    rejectUnauthorized: true,
    whitelist: 'default-allow.conf',
    blacklist: 'default-deny.conf',
    realIpHeader: 'X-Other-Client-IP',
    auth: false,
    authType: 'cookies',
    authCookie: 'ProxyAuth',
    customAuthHeader: 'X-Proxy-Auth',
    cookieMaxAge: 3600,
    modifiedHeaders: {
      Host: '%{serverOptions.serverHostname}:%{serverOptions.serverPort}',
      'Content-Length': null,
      'Transfer-Encoding': 'chunked',
    },
  }, null, 2));
  fs.writeFileSync(path.join(tmpDir, 'default-allow.conf'), '127.0.0.1\n');
  fs.writeFileSync(path.join(tmpDir, 'default-deny.conf'), '');
  fs.writeFileSync(path.join(tmpDir, 'malformed.json'), '[null]');

  fs.writeFileSync(path.join(servicesDir, 'public.json'), JSON.stringify({
    proxyHostnames: ['public.local', '**.wild.local'],
    serverHostname: '127.0.0.1',
    serverPort: upstreamPort,
    whitelist: 'default-allow.conf',
    uriBypass: {
      '/health': { statusCode: 200, statusMessage: 'OK', headers: { 'Content-Type': 'text/plain' }, data: 'ok ✓' },
      '/empty': { statusCode: 204, statusMessage: 'No Content' },
    },
  }, null, 2));

  fs.writeFileSync(path.join(servicesDir, 'disabled.json'), JSON.stringify({
    enabled: false,
    proxyHostnames: ['disabled.local'],
    serverHostname: '127.0.0.1',
    serverPort: upstreamPort,
  }, null, 2));

  fs.writeFileSync(path.join(servicesDir, 'redirect.json'), JSON.stringify({
    proxyHostnames: ['go.local'],
    redirect: 'https://example.com/target',
  }, null, 2));

  fs.writeFileSync(path.join(servicesDir, 'basic.json'), JSON.stringify({
    proxyHostnames: ['basic.local'],
    serverHostname: '127.0.0.1',
    serverPort: upstreamPort,
    auth: true,
    authType: 'basic',
    authPassword: { alice: 's3cr3t' },
  }, null, 2));

  fs.writeFileSync(path.join(servicesDir, 'header.json'), JSON.stringify({
    proxyHostnames: ['header.local'],
    serverHostname: '127.0.0.1',
    serverPort: upstreamPort,
    auth: true,
    authType: 'custom-header',
    authPassword: 'token123',
  }, null, 2));

  fs.writeFileSync(path.join(servicesDir, 'form.json'), JSON.stringify({
    proxyHostnames: ['form.local'],
    serverHostname: '127.0.0.1',
    serverPort: upstreamPort,
    auth: true,
    authType: 'form',
    authPassword: ['pass1', 'pass2'],
  }, null, 2));

  fs.writeFileSync(path.join(servicesDir, 'bad-whitelist.json'), JSON.stringify({
    proxyHostnames: ['badwl.local'],
    serverHostname: '127.0.0.1',
    serverPort: upstreamPort,
    whitelist: 'does-not-exist.conf',
  }, null, 2));
  fs.writeFileSync(path.join(servicesDir, 'invalid-ip-list.json'), JSON.stringify({
    proxyHostnames: ['invalid-list.local'],
    serverHostname: '127.0.0.1',
    serverPort: upstreamPort,
    blacklist: 'malformed.json',
  }));

  const child = spawn(process.execPath, [indexJs, 'start'], {
    cwd: tmpDir,
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  // Wait for proxy port to accept connections
  await new Promise((resolve, reject) => {
    const deadline = Date.now() + 5000;
    const tryConnect = () => {
      const s = net.connect({ host: '127.0.0.1', port: proxyPort }, () => {
        s.destroy();
        resolve();
      });
      s.on('error', () => {
        if (Date.now() > deadline) reject(new Error('Proxy did not start in time'));
        else setTimeout(tryConnect, 50);
      });
    };
    tryConnect();
  });

  t.after(async () => {
    child.kill('SIGTERM');
    await new Promise(resolve => child.once('exit', resolve));
    await new Promise(resolve => upstream.close(resolve));
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  // 1. Standard forwarding + ** wildcard + Host header rewrite
  let resp = await rawRequest(proxyPort, 'GET /hello HTTP/1.1\r\nHost: a.b.wild.local\r\n\r\n');
  assert.match(resp, /^HTTP\/1\.1 200 OK/);
  let payload = JSON.parse(resp.split('\r\n\r\n')[1]);
  assert.equal(payload.url, '/hello');
  assert.equal(payload.headers.host, `127.0.0.1:${upstreamPort}`);

  // 2. URI bypass with UTF-8 data (accurate byte length) and undefined data
  resp = await rawRequest(proxyPort, 'GET /health HTTP/1.1\r\nHost: public.local\r\n\r\n');
  assert.match(resp, /^HTTP\/1\.1 200 OK/);
  assert.match(resp, new RegExp(`Content-Length: ${Buffer.byteLength('ok ✓')}`));
  assert.equal(resp.split('\r\n\r\n')[1], 'ok ✓');

  resp = await rawRequest(proxyPort, 'GET /empty HTTP/1.1\r\nHost: public.local\r\n\r\n');
  assert.match(resp, /^HTTP\/1\.1 204 No Content/);

  // 3. Redirect
  resp = await rawRequest(proxyPort, 'GET / HTTP/1.1\r\nHost: go.local\r\n\r\n');
  assert.match(resp, /^HTTP\/1\.1 302 Found/);
  assert.match(resp, /Location: https:\/\/example\.com\/target/);

  // 4. Disabled service drops connection
  resp = await rawRequest(proxyPort, 'GET / HTTP/1.1\r\nHost: disabled.local\r\n\r\n');
  assert.equal(resp, '');

  // 5. Security: Transfer-Encoding returns 501, duplicate/malformed/bare-LF headers, absolute-URI & pipelining drop connection
  resp = await rawRequest(proxyPort, 'POST / HTTP/1.1\r\nHost: public.local\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n');
  assert.match(resp, /^HTTP\/1\.1 501 Not Implemented/);

  resp = await rawRequest(proxyPort, 'GET / HTTP/1.1\r\nHost: public.local\r\nHost: evil.local\r\n\r\n');
  assert.equal(resp, '');

  resp = await rawRequest(proxyPort, 'GET / HTTP/1.1\r\nHost: public.local\r\nX-Foo: bar\nTransfer-Encoding: chunked\r\n\r\n');
  assert.equal(resp, '');

  resp = await rawRequest(proxyPort, 'GET http://evil.example/ HTTP/1.1\r\nHost: public.local\r\n\r\n');
  assert.equal(resp, '');

  resp = await rawRequest(proxyPort, 'GET /a HTTP/1.1\r\nHost: public.local\r\n\r\nGET /b HTTP/1.1\r\nHost: public.local\r\n\r\n');
  assert.equal(resp, '');

  // 5b. Hop-by-hop headers (Upgrade / h2c / Connection-listed headers) are stripped before upstream
  resp = await rawRequest(proxyPort, 'GET /hello HTTP/1.1\r\nHost: public.local\r\nConnection: Upgrade, X-Hop-Secret\r\nUpgrade: h2c\r\nX-Hop-Secret: dropme\r\n\r\n');
  assert.match(resp, /^HTTP\/1\.1 200 OK/);
  payload = JSON.parse(resp.split('\r\n\r\n')[1]);
  assert.equal(payload.headers.upgrade, undefined);
  assert.equal(payload.headers['x-hop-secret'], undefined);

  // Framing and origin metadata survive configurable forwarding and filtering.
  resp = await rawRequest(proxyPort, [
    'POST /ingest HTTP/1.1\r\nHost: public.local\r\nContent-Length: 5\r\nOrigin: https://client.example\r\n' +
      'X-Forwarded-For: 192.0.2.5\r\nX-Other-Client-IP: 192.0.2.6\r\nForwarded: for=192.0.2.7\r\n\r\n',
    'hello',
  ]);
  assert.match(resp, /^HTTP\/1\.1 200 OK/);
  payload = JSON.parse(resp.split('\r\n\r\n')[1]);
  assert.equal(payload.body, 'hello');
  assert.equal(payload.headers['content-length'], '5');
  assert.equal(payload.headers['transfer-encoding'], undefined);
  assert.equal(payload.headers.origin, 'https://client.example');
  assert.equal(payload.headers['x-forwarded-for'], '127.0.0.1');
  assert.equal(payload.headers['x-other-client-ip'], undefined);
  assert.equal(payload.headers.forwarded, undefined);

  // 5c. Slowloris header timeout disconnects stalled client
  const slowStart = Date.now();
  resp = await rawRequest(proxyPort, 'GET / HTTP/1.1\r\nHost: public.local\r\n');
  assert.equal(resp, '');
  assert.ok(Date.now() - slowStart < 2000, 'Slowloris connection should time out promptly');
  assert.equal(await rawRequest(proxyPort, [
    'GET /health HTTP/1.1\r\nHost: public.local\r\nX-Comment: ', ...Array(30).fill('a'), '\r\n\r\n',
  ]), '');
  assert.equal(await rawRequest(proxyPort, [
    'POST /upload HTTP/1.1\r\nHost: public.local\r\nContent-Length: 18\r\n\r\n', ...Array(18).fill('a'),
  ]), '');

  // 6. Basic auth: 401 then 200 with Authorization header stripped
  resp = await rawRequest(proxyPort, 'GET /secret HTTP/1.1\r\nHost: basic.local\r\n\r\n');
  assert.match(resp, /^HTTP\/1\.1 401 Unauthorized/);
  assert.match(resp, /WWW-Authenticate: Basic/);

  const creds = Buffer.from('alice:s3cr3t').toString('base64');
  resp = await rawRequest(proxyPort, `GET /secret HTTP/1.1\r\nHost: basic.local\r\nAuthorization: Basic ${creds}\r\n\r\n`);
  assert.match(resp, /^HTTP\/1\.1 200 OK/);
  payload = JSON.parse(resp.split('\r\n\r\n')[1]);
  assert.equal(payload.headers.authorization, undefined);

  // 7. Custom header auth: stripped before upstream
  resp = await rawRequest(proxyPort, 'GET /api HTTP/1.1\r\nHost: header.local\r\nX-Proxy-Auth: token123\r\n\r\n');
  assert.match(resp, /^HTTP\/1\.1 200 OK/);
  payload = JSON.parse(resp.split('\r\n\r\n')[1]);
  assert.equal(payload.headers['x-proxy-auth'], undefined);

  // 8. Form/cookie auth with split-packet POST body & opaque HttpOnly session
  resp = await rawRequest(proxyPort, 'GET /private HTTP/1.1\r\nHost: form.local\r\n\r\n');
  assert.match(resp, /^HTTP\/1\.1 401 Unauthorized/);
  assert.match(resp, /X-Frame-Options: DENY/);
  assert.match(resp, /X-Content-Type-Options: nosniff/);
  assert.match(resp, /const simplePass = true;/); // array of passwords => simplePass=true
  assert.doesNotMatch(resp, /github\.com|HTTP-Reverse-Proxy/i);

  const formBody = 'proxy_password_form.local=pass2';
  const loginHeaders =
    `POST /proxy_authentication?hostname=form.local HTTP/1.1\r\n` +
    `Host: form.local\r\n` +
    `Content-Type: application/x-www-form-urlencoded\r\n` +
    `Content-Length: ${Buffer.byteLength(formBody)}\r\n\r\n`;
  // Send headers and body in two separate TCP writes!
  resp = await rawRequest(proxyPort, [loginHeaders, formBody]);
  assert.match(resp, /^HTTP\/1\.1 302 Found/);
  const cookieMatch = resp.match(/Set-Cookie: ProxyAuth=([^;]+);.*HttpOnly/);
  assert.ok(cookieMatch, 'Expected opaque HttpOnly session cookie');
  const sessionToken = cookieMatch[1];
  assert.notEqual(sessionToken, 'pass2');

  // Use session cookie; verify it is stripped while other cookies are preserved
  resp = await rawRequest(proxyPort, `GET /private HTTP/1.1\r\nHost: form.local\r\nCookie: ProxyAuth=${sessionToken}; other=keep\r\n\r\n`);
  assert.match(resp, /^HTTP\/1\.1 200 OK/);
  payload = JSON.parse(resp.split('\r\n\r\n')[1]);
  assert.equal(payload.headers.cookie, 'other=keep');

  // 9. Missing per-service whitelist fails closed without crashing the proxy
  resp = await rawRequest(proxyPort, 'GET / HTTP/1.1\r\nHost: badwl.local\r\n\r\n');
  assert.equal(resp, '');
  // Verify proxy is still alive afterwards!
  resp = await rawRequest(proxyPort, 'GET /health HTTP/1.1\r\nHost: public.local\r\n\r\n');
  assert.match(resp, /^HTTP\/1\.1 200 OK/);

  // 10. Auth brute-force rate limiting (authMaxFailures=3) returns 429
  for (let i = 0; i < 3; i++) {
    resp = await rawRequest(proxyPort, 'GET /api HTTP/1.1\r\nHost: header.local\r\nX-Proxy-Auth: wrong\r\n\r\n');
    assert.match(resp, /^HTTP\/1\.1 401 Unauthorized/);
  }
  resp = await rawRequest(proxyPort, 'GET /api HTTP/1.1\r\nHost: header.local\r\nX-Proxy-Auth: token123\r\n\r\n');
  assert.match(resp, /^HTTP\/1\.1 429 Too Many Requests/);
  assert.match(resp, /Retry-After:/);
  assert.match(await rawRequest(proxyPort, `GET /private HTTP/1.1\r\nHost: form.local\r\nCookie: ProxyAuth=${sessionToken}\r\n\r\n`), /^HTTP\/1\.1 200 OK/);
  for (let i = 0; i < 3; i++) {
    await rawRequest(proxyPort, 'GET /private HTTP/1.1\r\nHost: form.local\r\nCookie: ProxyAuth=expired\r\n\r\n');
  }
  assert.match(await rawRequest(proxyPort, 'GET /private HTTP/1.1\r\nHost: form.local\r\n\r\n'), /^HTTP\/1\.1 429/);
  assert.match(await rawRequest(proxyPort, `GET /private HTTP/1.1\r\nHost: form.local\r\nCookie: ProxyAuth=${sessionToken}\r\n\r\n`), /^HTTP\/1\.1 200 OK/);
  assert.equal(await rawRequest(proxyPort, 'GET / HTTP/1.1\r\nHost: invalid-list.local\r\n\r\n'), '');
  fs.writeFileSync(path.join(tmpDir, 'default-deny.conf'), '127.0.0.0/8\n');
  assert.equal(await rawRequest(proxyPort, 'GET / HTTP/1.1\r\nHost: go.local\r\n\r\n'), '');
  fs.writeFileSync(path.join(tmpDir, 'default-deny.conf'), '');

  const configFile = path.join(tmpDir, 'config.json');
  const config = JSON.parse(fs.readFileSync(configFile, 'utf8'));
  fs.writeFileSync(configFile, JSON.stringify({ ...config, trustedProxyIps: ['127.0.0.1'] }));
  const trustedRequest = 'GET /hello HTTP/1.1\r\nHost: public.local\r\nX-Other-Client-IP: 2001:0DB8::A\r\n\r\n';
  const deadline = Date.now() + 3500;
  do {
    resp = await rawRequest(proxyPort, trustedRequest);
    payload = JSON.parse(resp.split('\r\n\r\n')[1]);
    if (payload.headers['x-forwarded-for'] === '2001:db8::a') break;
    await delay(40);
  } while (Date.now() < deadline);
  assert.equal(payload.headers['x-forwarded-for'], '2001:db8::a');

  fs.writeFileSync(path.join(tmpDir, 'default-allow.conf'), '192.0.2.20\n');
  assert.equal(await rawRequest(proxyPort, 'GET /health HTTP/1.1\r\nHost: public.local\r\n\r\n'), '');
  assert.equal(await rawRequest(proxyPort, 'GET / HTTP/1.1\r\nHost: go.local\r\n\r\n'), '');
});

test('global policy fails closed at startup and reloads atomically', { timeout: 15_000 }, async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'proxy-policy-test-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  fs.mkdirSync(path.join(dir, 'services'));
  fs.writeFileSync(path.join(dir, 'services', '_defaults.json'), '{}');
  fs.writeFileSync(path.join(dir, 'services', 'site.json'), JSON.stringify({
    proxyHostnames: ['policy.local'], redirect: 'https://example.test/',
  }));
  const port = await getFreePort();
  const configFile = path.join(dir, 'config.json');
  const configure = whitelist => fs.writeFileSync(configFile, JSON.stringify({
    port, whitelist, hostname: '127.0.0.1', logLevel: 0,
  }));
  const launch = () => spawn(process.execPath, [indexJs, 'start'], { cwd: dir, stdio: 'ignore' });

  configure('missing.conf');
  const failed = launch();
  assert.equal((await once(failed, 'exit'))[0], 1);
  fs.writeFileSync(path.join(dir, 'first.conf'), '127.0.0.1\n');
  configure('first.conf');
  const running = launch();
  const exited = once(running, 'exit');
  t.after(async () => {
    running.kill();
    await exited;
  });

  const request = () => rawRequest(port, 'GET / HTTP/1.1\r\nHost: policy.local\r\n\r\n');
  async function waitForReply(matches) {
    const deadline = Date.now() + 3500;
    let reply;
    do {
      try {
        reply = await request();
        if (matches(reply)) return;
      } catch (err) {
        if (err.code !== 'ECONNREFUSED') throw err;
      }
      await delay(40);
    } while (Date.now() < deadline);
    assert.fail(`Global access policy did not converge. Last reply: ${reply}`);
  }
  const allowed = reply => /^HTTP\/1\.1 302/.test(reply);
  await waitForReply(allowed);
  configure('second.conf');
  await delay(750);
  assert.match(await request(), /^HTTP\/1\.1 302/);
  fs.writeFileSync(path.join(dir, 'second.conf'), '192.0.2.1\n');
  await waitForReply(reply => reply === '');
  fs.writeFileSync(path.join(dir, 'second.conf'), 'invalid\n');
  await delay(750);
  assert.equal(await request(), '');
  fs.writeFileSync(path.join(dir, 'second.conf'), '127.0.0.1\n');
  await waitForReply(allowed);
});

test('existing installation without adminToken auto-generates and enforces a secure token', { timeout: 10_000 }, async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'proxy-legacy-admin-test-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  fs.mkdirSync(path.join(dir, 'services'));
  fs.writeFileSync(path.join(dir, 'services', '_defaults.json'), '{}');

  const proxyPort = await getFreePort();
  const adminPort = await getFreePort();
  const configFile = path.join(dir, 'config.json');
  fs.writeFileSync(configFile, JSON.stringify({
    port: proxyPort,
    hostname: '127.0.0.1',
    adminPort: String(adminPort),
    adminHostname: '',
    logLevel: 0,
  }, null, 2));

  const child = spawn(process.execPath, [indexJs, 'start'], { cwd: dir, stdio: ['ignore', 'pipe', 'pipe'] });
  const exited = once(child, 'exit');
  let stdout = '';
  child.stdout.on('data', chunk => { stdout += chunk.toString('utf8'); });
  t.after(async () => {
    child.kill('SIGTERM');
    await exited;
  });

  const adminUrl = `http://127.0.0.1:${adminPort}`;
  const deadline = Date.now() + 5000;
  let unauthRes;
  do {
    try {
      unauthRes = await fetch(`${adminUrl}/api/services`);
      break;
    } catch {
      await delay(50);
    }
  } while (Date.now() < deadline);

  assert.ok(unauthRes, 'Admin server should start automatically on legacy config');
  assert.equal(unauthRes.status, 401);

  const updatedConfig = JSON.parse(fs.readFileSync(configFile, 'utf8'));
  const secret = updatedConfig.adminPassword || updatedConfig.adminToken;
  assert.equal(typeof secret, 'string');
  assert.ok(secret.length >= 32);
  assert.match(stdout, new RegExp(secret.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')));

  const authRes = await fetch(`${adminUrl}/api/services`, {
    headers: { Authorization: `Bearer ${secret}` },
  });
  assert.equal(authRes.status, 200);
});
