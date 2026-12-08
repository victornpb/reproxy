const http = require('http');
const crypto = require('crypto');
const { promises: fs, constants } = require('fs');
const { compile } = require('@vue/compiler-dom');
const path = require('path');
const { URL } = require('url');
const { parseTxtFile, validateIpList, parseCookies } = require('./utils');

const CLI_PATH = path.resolve(__dirname);

const ADMIN_HTML = path.join(CLI_PATH, 'admin.html');
const VUE_RUNTIME = require.resolve('vue/dist/vue.runtime.esm-browser.prod.js');
const DEFAULT_BODY_LIMIT = 1024 * 1024;
const ADMIN_AUTH_MAX_FAILURES = 10;
const ADMIN_AUTH_LOCKOUT_MS = 5 * 60 * 1000;
const ADMIN_SESSION_COOKIE = 'reproxy_admin_session';
const ADMIN_SESSION_TTL_SEC = 7 * 24 * 60 * 60;
const MAX_ADMIN_SESSIONS = 1000;
const adminAuthFailures = new Map();
const adminSessions = new Map();

function hashSecret(secret) {
  return crypto.createHash('sha256').update(String(secret)).digest('hex');
}

function pruneAdminSessions(now = Date.now()) {
  for (const [id, session] of adminSessions.entries()) {
    if (session.expiresAt <= now) adminSessions.delete(id);
  }
  while (adminSessions.size >= MAX_ADMIN_SESSIONS) {
    const oldest = adminSessions.keys().next().value;
    if (oldest === undefined) break;
    adminSessions.delete(oldest);
  }
}

function createAdminSession(secret) {
  pruneAdminSessions();
  const id = crypto.randomBytes(32).toString('base64url');
  adminSessions.set(id, {
    secretHash: hashSecret(secret),
    expiresAt: Date.now() + ADMIN_SESSION_TTL_SEC * 1000,
  });
  return id;
}

function hasValidAdminSession(req, secret) {
  const cookies = parseCookies(req.headers.cookie || '');
  const id = cookies[ADMIN_SESSION_COOKIE];
  if (!id) return { valid: false, attempted: false };
  const session = adminSessions.get(id);
  if (!session) return { valid: false, attempted: true };
  if (session.expiresAt <= Date.now()) {
    adminSessions.delete(id);
    return { valid: false, attempted: false };
  }
  if (session.secretHash !== hashSecret(secret)) {
    adminSessions.delete(id);
    return { valid: false, attempted: true };
  }
  return { valid: true, attempted: true, id };
}

function getAdminLockoutMs(ip, now = Date.now()) {
  const entry = adminAuthFailures.get(ip);
  if (!entry) return 0;
  if (entry.lockoutUntil > now) return entry.lockoutUntil - now;
  if (now - entry.windowStart > ADMIN_AUTH_LOCKOUT_MS) adminAuthFailures.delete(ip);
  return 0;
}

function recordAdminAuthFailure(ip, now = Date.now()) {
  if (adminAuthFailures.size >= 1000) {
    for (const [k, v] of adminAuthFailures.entries()) {
      if (v.lockoutUntil <= now && now - v.windowStart > ADMIN_AUTH_LOCKOUT_MS) adminAuthFailures.delete(k);
    }
  }
  if (adminAuthFailures.size >= 10_000 && !adminAuthFailures.has(ip)) {
    adminAuthFailures.delete(adminAuthFailures.keys().next().value);
  }
  let entry = adminAuthFailures.get(ip);
  if (!entry || now - entry.windowStart > ADMIN_AUTH_LOCKOUT_MS) {
    entry = { count: 0, windowStart: now, lockoutUntil: 0 };
  }
  entry.count += 1;
  if (entry.count >= ADMIN_AUTH_MAX_FAILURES) entry.lockoutUntil = now + ADMIN_AUTH_LOCKOUT_MS;
  adminAuthFailures.set(ip, entry);
  return entry.lockoutUntil > now ? entry.lockoutUntil - now : 0;
}

function getCurrentDir() {
  return process.cwd();
}

function getServicesDir() {
  return path.join(getCurrentDir(), 'services');
}

function getConfigFile() {
  return path.join(getCurrentDir(), 'config.json');
}

const routes = [];
function on(method, pattern, handler) {
  const names = [];
  const regex = new RegExp('^' + pattern.replace(/:([^/]+)/g, (_, n) => {
    names.push(n);
    return '([^/]+)';
  }) + '$');
  routes.push({ method, regex, names, handler });
}

function jsonResponse(res, status, data) {
  const body = JSON.stringify(data, null, 2);
  res.writeHead(status, {
    'Content-Type': 'application/json',
    'Content-Length': Buffer.byteLength(body),
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

function parseBody(req, limit = DEFAULT_BODY_LIMIT) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    let rejected = false;
    req.on('data', chunk => {
      size += chunk.length;
      if (size > limit) {
        if (!rejected) {
          rejected = true;
          reject(Object.assign(new Error('Request body too large'), { statusCode: 413 }));
        }
        return;
      }
      if (rejected) return;
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (rejected) return;
      const body = Buffer.concat(chunks).toString('utf8');
      if (!body) return resolve({});
      try {
        const parsed = JSON.parse(body);
        resolve(parsed);
      } catch (e) {
        reject(Object.assign(new Error('Invalid JSON'), { statusCode: 400 }));
      }
    });
    req.on('error', reject);
  });
}

function normalizeStartOptions(portOrOptions, maybeOptions) {
  const input = typeof portOrOptions === 'object' && portOrOptions !== null
    ? portOrOptions
    : { ...maybeOptions, port: portOrOptions };
  const rawPort = input.port ?? 3001;
  const port = typeof rawPort === 'string' && /^\d+$/.test(rawPort.trim()) ? Number(rawPort.trim()) : rawPort;
  const rawHost = typeof input.hostname === 'string' ? input.hostname.trim() : input.hostname;
  const hostname = !rawHost || rawHost === 'localhost' ? '127.0.0.1' : rawHost;
  if (!['127.0.0.1', '::1'].includes(hostname)) throw new Error('Admin must bind to a loopback address');
  if (!Number.isInteger(port) || port < 0 || port > 65535) throw new Error('Invalid admin port');
  const secret = input.password !== undefined && input.password !== null && input.password !== ''
    ? input.password
    : input.token;
  if (typeof secret !== 'string' || secret.length < 8 || secret.length > 256 ||
      /[\x00-\x1f\x7f]/.test(secret) || !secret.trim()) {
    throw new Error('Admin requires a password or token of 8 to 256 characters');
  }
  const externalOrigin = input.origin ? new URL(input.origin) : null;
  if (externalOrigin && (externalOrigin.protocol !== 'https:' || externalOrigin.username || externalOrigin.password ||
      externalOrigin.pathname !== '/' || externalOrigin.search || externalOrigin.hash)) {
    throw new Error('Admin external origin must be an HTTPS origin');
  }
  return { port, hostname, token: secret, externalOrigin };
}

async function ensureAdminToken(configuredSecret) {
  if (configuredSecret !== undefined && configuredSecret !== null && configuredSecret !== '') {
    return { token: configuredSecret, generated: false, persisted: false };
  }
  const token = crypto.randomBytes(32).toString('base64url');
  let persisted = false;
  try {
    const configFile = getConfigFile();
    const cfg = JSON.parse(await readManagedFile(configFile));
    if (cfg && typeof cfg === 'object' && !Array.isArray(cfg)) {
      cfg.adminPassword = token;
      await writeManagedFile(configFile, JSON.stringify(cfg, null, 2));
      persisted = true;
    }
  } catch {
    persisted = false;
  }
  return { token, generated: true, persisted };
}

function timingSafeMatch(actual = '', expected = '') {
  const actualBuffer = Buffer.from(String(actual));
  const expectedBuffer = Buffer.from(String(expected));
  if (actualBuffer.length !== expectedBuffer.length) return false;
  return crypto.timingSafeEqual(actualBuffer, expectedBuffer);
}

function hasValidAdminToken(req, token) {
  const authHeader = req.headers.authorization || '';
  const prefix = 'Bearer ';
  if (!authHeader.startsWith(prefix)) return false;
  return timingSafeMatch(authHeader.slice(prefix.length).trim(), token);
}

function allowedAdminOrigin(host, address, externalOrigin) {
  const localPort = address.port === 80 ? '' : `:${address.port}`;
  const localHosts = address.family === 'IPv6' ? ['[::1]', 'localhost'] : ['127.0.0.1', 'localhost'];
  if (localHosts.some(name => host === name + localPort)) return `http://${host}`;
  if (externalOrigin && host === externalOrigin.host) return externalOrigin.origin;
  return null;
}

function resolveManagedPath(filePath, label) {
  const currentDir = getCurrentDir();
  if (typeof filePath !== 'string') throw Object.assign(new Error(`Invalid ${label} path`), { statusCode: 400 });
  const resolved = path.resolve(currentDir, filePath);
  const relative = path.relative(currentDir, resolved);
  const extension = path.extname(relative).toLowerCase();
  const listFile = ['.conf', '.txt'].includes(extension) ||
    (extension === '.json' && relative.startsWith('access-lists' + path.sep));
  if (!resolved.startsWith(currentDir + path.sep) || !listFile) {
    throw Object.assign(new Error(`Invalid ${label} path`), { statusCode: 400 });
  }
  return resolved;
}

async function checkManagedFile(file, allowMissing = false) {
  const directory = path.dirname(file);
  const root = getCurrentDir();
  const expected = path.join(await fs.realpath(root), path.relative(root, directory));
  if (await fs.realpath(directory) !== expected) {
    throw Object.assign(new Error('Managed directories cannot contain symlinks'), { statusCode: 400 });
  }
  let stat;
  try {
    stat = await fs.lstat(file);
  } catch (err) {
    if (allowMissing && err.code === 'ENOENT') return;
    throw err;
  }
  if (!stat.isFile() || stat.nlink !== 1) {
    throw Object.assign(new Error('Managed files must be regular files with one link'), { statusCode: 400 });
  }
}

async function readManagedFile(file) {
  await checkManagedFile(file);
  const handle = await fs.open(file, constants.O_RDONLY | (constants.O_NOFOLLOW || 0) | (constants.O_NONBLOCK || 0));
  try {
    const stat = await handle.stat();
    if (!stat.isFile() || stat.nlink !== 1) throw new Error('Invalid managed file');
    return await handle.readFile('utf8');
  } finally {
    await handle.close();
  }
}

async function writeManagedFile(file, content, { create = false, allowMissing = false } = {}) {
  await checkManagedFile(file, create || allowMissing);
  const temporary = path.join(path.dirname(file), `.config-${crypto.randomUUID()}.tmp`);
  const handle = await fs.open(temporary, 'wx', 0o600);
  try {
    try {
      await handle.writeFile(content, 'utf8');
    } finally {
      await handle.close();
    }
    await checkManagedFile(file, create || allowMissing);
    if (create) await fs.link(temporary, file);
    else await fs.rename(temporary, file);
  } finally {
    await fs.unlink(temporary).catch(err => {
      if (err.code !== 'ENOENT') console.error('Could not remove temporary configuration file:', err.message);
    });
  }
}

function getServiceFile(name) {
  if (!validateName(name)) {
    throw Object.assign(new Error('Invalid name'), { statusCode: 403 });
  }
  return path.join(getServicesDir(), `${name}.json`);
}

async function loadAdminAssets() {
  const html = await fs.readFile(ADMIN_HTML, 'utf8');
  const template = /<!-- admin-template -->([\s\S]+?)<!-- \/admin-template -->/;
  const script = /<script type="module">([\s\S]+?)<\/script>/;
  const render = compile(html.match(template)[1].trim(), {
    mode: 'module',
    runtimeModuleName: '/assets/vue.js',
  }).code;
  return {
    '/': {
      type: 'text/html; charset=utf-8',
      body: html.replace(template, '<div id="app"></div>')
        .replace(script, '<script type="module" src="/assets/admin.js"></script>'),
    },
    '/assets/admin.js': { type: 'text/javascript; charset=utf-8', body: render + '\n' + html.match(script)[1] },
    '/assets/vue.js': { type: 'text/javascript; charset=utf-8', body: await fs.readFile(VUE_RUNTIME) },
  };
}

on('GET', '/api/services', async (req, res) => {
  try {
    const servicesDir = getServicesDir();
    const files = await fs.readdir(servicesDir);
    const out = [];
    for (const f of files) {
      if (f.endsWith('.json')) {
        try {
          const text = await readManagedFile(path.join(servicesDir, f));
          const cfg = JSON.parse(text);
          out.push({ name: path.basename(f, '.json'), config: cfg });
        } catch (err) {
          console.error(`Failed to read service file ${f}:`, err.message);
        }
      }
    }
    jsonResponse(res, 200, out);
  } catch {
    jsonResponse(res, 500, { error: 'Could not list services' });
  }
});

const DISALLOWED_SERVER_OPTIONS = new Set(['host', 'port', 'rejectUnauthorized', 'servername']);
const DISALLOWED_PROXY_SERVER_OPTIONS = new Set(['key', 'cert', 'handshakeTimeout']);

function validateAdditionalOptions(options, disallowed, label) {
  if (options === undefined || options === null) return;
  if (typeof options !== 'object' || Array.isArray(options)) {
    throw Object.assign(new Error(`${label} must be an object`), { statusCode: 400 });
  }
  for (const key of Object.keys(options)) {
    if (disallowed.has(key)) {
      throw Object.assign(new Error(`${label} cannot override "${key}"`), { statusCode: 400 });
    }
  }
}

function validateServiceConfig(config) {
  for (const list of ['whitelist', 'blacklist']) {
    const value = config[list];
    if (value === undefined || value === null || value === '') continue;
    resolveManagedPath(value, list);
  }
  validateAdditionalOptions(config.additionalServerOptions, DISALLOWED_SERVER_OPTIONS, 'additionalServerOptions');
}

on('POST', '/api/services', async (req, res) => {
  const { name, config } = req.body ?? {};
  if (!name || typeof config !== 'object' || config === null || Array.isArray(config)) {
    return jsonResponse(res, 400, { error: 'Missing name or invalid config' });
  }
  let file;
  try {
    validateServiceConfig(config);
    file = getServiceFile(name);
  } catch (error) {
    return jsonResponse(res, error.statusCode || 400, { error: error.message });
  }
  try {
    await writeManagedFile(file, JSON.stringify(config, null, 2), { create: true });
    jsonResponse(res, 201, { name, config });
  } catch (err) {
    if (err.code === 'EEXIST') return jsonResponse(res, 400, { error: 'Already exists' });
    jsonResponse(res, err.statusCode || 500, { error: err.statusCode ? err.message : 'Could not create service' });
  }
});

on('GET', '/api/services/:name', async (req, res, p) => {
  let file;
  try {
    file = getServiceFile(p.name);
  } catch (error) {
    return jsonResponse(res, error.statusCode || 400, { error: error.message });
  }
  try {
    const text = await readManagedFile(file);
    const cfg = JSON.parse(text);
    jsonResponse(res, 200, { name: p.name, config: cfg });
  } catch {
    jsonResponse(res, 404, { error: 'Not found or invalid JSON' });
  }
});

on('PUT', '/api/services/:name', async (req, res, p) => {
  let file;
  try {
    file = getServiceFile(p.name);
  } catch (error) {
    return jsonResponse(res, error.statusCode || 400, { error: error.message });
  }
  try {
    await checkManagedFile(file);
  } catch {
    return jsonResponse(res, 404, { error: 'Not found' });
  }
  const { name, config: cfg } = req.body ?? {};
  if (!name || typeof cfg !== 'object' || cfg === null || Array.isArray(cfg)) {
    return jsonResponse(res, 400, { error: 'Missing name or invalid config' });
  }
  if (p.name.toLowerCase() === '_defaults' && name !== p.name) {
    return jsonResponse(res, 403, { error: 'Service defaults cannot be renamed' });
  }
  let destination;
  try {
    validateServiceConfig(cfg);
    destination = getServiceFile(name);
  } catch (error) {
    return jsonResponse(res, error.statusCode || 400, { error: error.message });
  }
  try {
    const content = JSON.stringify(cfg, null, 2);
    if (destination === file) {
      await writeManagedFile(file, content);
    } else if (destination.toLowerCase() === file.toLowerCase()) {
      const fileStat = await fs.lstat(file);
      let destStat = null;
      try {
        destStat = await fs.lstat(destination);
      } catch (err) {
        if (err.code !== 'ENOENT') throw err;
      }
      if (destStat && (destStat.dev !== fileStat.dev || destStat.ino !== fileStat.ino)) {
        const conflict = new Error('A service with that name already exists');
        conflict.code = 'EEXIST';
        throw conflict;
      }
      await writeManagedFile(file, content);
      await fs.rename(file, destination);
    } else {
      await checkManagedFile(file);
      await writeManagedFile(destination, content, { create: true });
      try {
        await fs.unlink(file);
      } catch (error) {
        await fs.unlink(destination);
        throw error;
      }
    }
    jsonResponse(res, 200, { name, config: cfg });
  } catch (error) {
    if (error.code === 'EEXIST') return jsonResponse(res, 409, { error: 'A service with that name already exists' });
    jsonResponse(res, error.statusCode || 500, { error: error.statusCode ? error.message : 'Could not update service' });
  }
});

on('DELETE', '/api/services/:name', async (req, res, p) => {
  if (p.name.toLowerCase() === '_defaults') {
    return jsonResponse(res, 403, { error: 'Service defaults cannot be deleted' });
  }
  let file;
  try {
    file = getServiceFile(p.name);
  } catch (error) {
    return jsonResponse(res, error.statusCode || 400, { error: error.message });
  }
  try {
    await checkManagedFile(file);
    await fs.unlink(file);
    res.writeHead(204);
    res.end();
  } catch {
    jsonResponse(res, 404, { error: 'Not found' });
  }
});

on('GET', '/api/config', async (req, res) => {
  try {
    const text = await readManagedFile(getConfigFile());
    const cfg = JSON.parse(text);
    jsonResponse(res, 200, cfg);
  } catch {
    jsonResponse(res, 500, { error: 'Could not read or invalid JSON' });
  }
});

on('PUT', '/api/config', async (req, res) => {
  const cfg = req.body;
  try {
    if (typeof cfg !== 'object' || cfg === null || Array.isArray(cfg)) {
      throw Object.assign(new Error('Config must be a JSON object'), { statusCode: 400 });
    }
    if (cfg.port !== undefined && cfg.port !== null && cfg.port !== '') {
      const port = typeof cfg.port === 'string' && /^\d+$/.test(cfg.port.trim()) ? Number(cfg.port.trim()) : cfg.port;
      if (!Number.isInteger(port) || port < 1 || port > 65535) {
        throw Object.assign(new Error('Proxy port must be an integer between 1 and 65535'), { statusCode: 400 });
      }
    }
    if (cfg.tls) {
      for (const field of ['key', 'cert']) {
        const value = cfg[field];
        if (typeof value !== 'string' || !value.trim()) {
          throw Object.assign(new Error(`TLS ${field} path is required when TLS is enabled`), { statusCode: 400 });
        }
        try {
          const resolved = path.resolve(getCurrentDir(), value);
          const stat = await fs.stat(resolved);
          if (!stat.isFile()) throw new Error('Not a file');
          await fs.access(resolved, constants.R_OK);
        } catch {
          throw Object.assign(new Error(`TLS ${field} file is missing or unreadable`), { statusCode: 400 });
        }
      }
    }
    validateIpList(cfg.trustedProxyIps ?? []);
    validateAdditionalOptions(cfg.additionalProxyServerOptions, DISALLOWED_PROXY_SERVER_OPTIONS, 'additionalProxyServerOptions');
    if (cfg.adminPort) normalizeStartOptions({
      port: cfg.adminPort,
      hostname: cfg.adminHostname,
      password: cfg.adminPassword,
      token: cfg.adminToken,
      origin: cfg.adminOrigin,
    });
    // Validate managed access list paths and contents before publishing configuration.
    for (const list of ['whitelist', 'blacklist']) {
      if (cfg[list]) {
        const listFile = resolveManagedPath(cfg[list], list);
        let content;
        try {
          content = await readManagedFile(listFile);
        } catch (err) {
          throw Object.assign(new Error(`Could not read ${list} file: ${err.message}`), { statusCode: err.statusCode || 400 });
        }
        validateIpList(listFile.toLowerCase().endsWith('.json') ? JSON.parse(content) : parseTxtFile(content));
      }
    }
  } catch (error) {
    return jsonResponse(res, error.statusCode || 400, { error: error.message || 'Invalid JSON' });
  }
  try {
    await writeManagedFile(getConfigFile(), JSON.stringify(cfg, null, 2));
    jsonResponse(res, 200, cfg);
  } catch {
    jsonResponse(res, 500, { error: 'Could not write config' });
  }
});

for (const list of ['whitelist', 'blacklist']) {
  async function readListPath() {
    const cfg = JSON.parse(await readManagedFile(getConfigFile()));
    if (!cfg[list]) throw Object.assign(new Error(`No ${list} path configured`), { statusCode: 400 });
    return { name: cfg[list], file: resolveManagedPath(cfg[list], list) };
  }

  on('GET', `/api/${list}`, async (req, res) => {
    try {
      const { name, file } = await readListPath();
      jsonResponse(res, 200, { path: name, content: await readManagedFile(file) });
    } catch (err) {
      jsonResponse(res, err.statusCode || 500, { error: err.message });
    }
  });

  on('PUT', `/api/${list}`, async (req, res) => {
    const content = req.body?.content;
    if (typeof content !== 'string') {
      return jsonResponse(res, 400, { error: `${list} content must be a string` });
    }
    try {
      const { name, file } = await readListPath();
      try {
        validateIpList(file.toLowerCase().endsWith('.json') ? JSON.parse(content) : parseTxtFile(content));
      } catch (err) {
        return jsonResponse(res, 400, { error: err.message });
      }
      await writeManagedFile(file, content, { allowMissing: true });
      jsonResponse(res, 200, { path: name, content });
    } catch (err) {
      jsonResponse(res, err.statusCode || 500, { error: err.message });
    }
  });
}

async function init() {
  await fs.mkdir(getServicesDir(), { recursive: true, mode: 0o700 });
  if (!(await fs.lstat(getServicesDir())).isDirectory()) throw new Error('Services must be a real directory');
  try {
    await checkManagedFile(getConfigFile());
  } catch (err) {
    if (err.code !== 'ENOENT') throw err;
    await writeManagedFile(getConfigFile(), '{}', { create: true });
  }
}

async function startServer(portOrOptions = 3001, maybeOptions) {
  const options = normalizeStartOptions(portOrOptions, maybeOptions);
  const assets = await loadAdminAssets();
  await init();
  let pendingMutation = Promise.resolve();
  const server = http.createServer({
    requestTimeout: 15_000,
    headersTimeout: 10_000,
    connectionsCheckingInterval: 1000,
  }, (req, res) => {
    const host = req.headers.host?.toLowerCase();
    const origin = allowedAdminOrigin(host, server.address(), options.externalOrigin);
    if (!origin) return jsonResponse(res, 421, { error: 'Unrecognized admin host' });
    if (!req.url?.startsWith('/') || req.url.startsWith('//') || req.url.includes('\\')) {
      return jsonResponse(res, 400, { error: 'Invalid request URL' });
    }
    const u = new URL(req.url, origin);
    const asset = req.method === 'GET' && Object.hasOwn(assets, u.pathname) ? assets[u.pathname] : null;
    if (asset) {
      res.writeHead(200, {
        'Content-Type': asset.type,
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
        'X-Frame-Options': 'DENY',
        'Referrer-Policy': 'no-referrer',
        'Content-Security-Policy': "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'self' 'unsafe-inline'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
      });
      return res.end(asset.body);
    }

    if (u.pathname.startsWith('/api/') && ['POST', 'PUT', 'DELETE'].includes(req.method)) {
      if (req.headers.origin && req.headers.origin !== origin) {
        return jsonResponse(res, 403, { error: 'Cross-origin request denied' });
      }
      if (['POST', 'PUT'].includes(req.method)) {
        const contentType = (req.headers['content-type'] || '').split(';', 1)[0].trim().toLowerCase();
        if (contentType !== 'application/json') {
          return jsonResponse(res, 415, { error: 'Content-Type must be application/json' });
        }
      }
    }

    if (u.pathname === '/api/login' && req.method === 'POST') {
      const clientIp = req.socket.remoteAddress || 'unknown';
      const lockoutMs = getAdminLockoutMs(clientIp);
      if (lockoutMs > 0) {
        res.setHeader('Retry-After', String(Math.max(1, Math.ceil(lockoutMs / 1000))));
        return jsonResponse(res, 429, { error: 'Too many failed authentication attempts' });
      }
      parseBody(req, 4096).then(body => {
        const postBodyLockoutMs = getAdminLockoutMs(clientIp);
        if (postBodyLockoutMs > 0) {
          res.setHeader('Retry-After', String(Math.max(1, Math.ceil(postBodyLockoutMs / 1000))));
          return jsonResponse(res, 429, { error: 'Too many failed authentication attempts' });
        }
        const provided = body?.password ?? body?.token ?? '';
        if (typeof provided !== 'string' || !provided || !timingSafeMatch(provided, options.token)) {
          const remaining = recordAdminAuthFailure(clientIp);
          if (remaining > 0) {
            res.setHeader('Retry-After', String(Math.max(1, Math.ceil(remaining / 1000))));
            return jsonResponse(res, 429, { error: 'Too many failed authentication attempts' });
          }
          return jsonResponse(res, 401, { error: 'Invalid password' });
        }
        adminAuthFailures.delete(clientIp);
        const sessionId = createAdminSession(options.token);
        const secure = origin.startsWith('https://') || req.socket.encrypted ? '; Secure' : '';
        res.setHeader('Set-Cookie', `${ADMIN_SESSION_COOKIE}=${sessionId}; Path=/; Max-Age=${ADMIN_SESSION_TTL_SEC}; HttpOnly; SameSite=Strict${secure}`);
        return jsonResponse(res, 200, { authenticated: true });
      }).catch(err => {
        return jsonResponse(res, err.statusCode || 400, { error: err.message || 'Invalid JSON' });
      });
      return;
    }

    if (u.pathname === '/api/logout' && req.method === 'POST') {
      const cookies = parseCookies(req.headers.cookie || '');
      if (cookies[ADMIN_SESSION_COOKIE]) adminSessions.delete(cookies[ADMIN_SESSION_COOKIE]);
      const secure = origin.startsWith('https://') || req.socket.encrypted ? '; Secure' : '';
      res.setHeader('Set-Cookie', `${ADMIN_SESSION_COOKIE}=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict${secure}`);
      return jsonResponse(res, 200, { authenticated: false });
    }

    if (u.pathname.startsWith('/api/')) {
      const clientIp = req.socket.remoteAddress || 'unknown';
      const hasBearerHeader = Boolean(req.headers.authorization);
      const bearerOk = hasBearerHeader && hasValidAdminToken(req, options.token);
      const session = bearerOk ? { valid: false, attempted: false } : hasValidAdminSession(req, options.token);
      const authenticated = bearerOk || session.valid;
      if (!authenticated) {
        if (session.attempted) {
          const secure = origin.startsWith('https://') || req.socket.encrypted ? '; Secure' : '';
          res.setHeader('Set-Cookie', `${ADMIN_SESSION_COOKIE}=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict${secure}`);
        }
        const attempted = hasBearerHeader || (session.attempted && u.pathname !== '/api/session');
        const lockoutMs = getAdminLockoutMs(clientIp) || (attempted ? recordAdminAuthFailure(clientIp) : 0);
        if (lockoutMs > 0) {
          res.setHeader('Retry-After', String(Math.max(1, Math.ceil(lockoutMs / 1000))));
          return jsonResponse(res, 429, { error: 'Too many failed authentication attempts' });
        }
        res.setHeader('WWW-Authenticate', 'Bearer realm="reverse-proxy-admin"');
        return jsonResponse(res, 401, { error: 'Unauthorized' });
      }
      adminAuthFailures.delete(clientIp);
      if (u.pathname === '/api/session' && req.method === 'GET') {
        return jsonResponse(res, 200, { authenticated: true });
      }
    }

    (async () => {
      for (const r of routes) {
        if (req.method === r.method) {
          const m = u.pathname.match(r.regex);
          if (m) {
            const params = {};
            r.names.forEach((n, i) => params[n] = m[i + 1]);
            if (req.method === 'POST' || req.method === 'PUT') {
              try {
                req.body = await parseBody(req);
              } catch (error) {
                return jsonResponse(res, error.statusCode || 400, { error: error.message || 'Invalid JSON' });
              }
            }
            if (['POST', 'PUT', 'DELETE'].includes(req.method)) {
              const mutation = pendingMutation.then(() => {
                if (!res.destroyed) return r.handler(req, res, params);
              });
              pendingMutation = mutation.catch(() => {});
              await mutation;
            } else {
              await r.handler(req, res, params);
            }
            return;
          }
        }
      }
      res.writeHead(404, { 'Content-Type': 'text/plain' });
      res.end('Not found');
    })().catch(err => {
      console.error('Unhandled admin server error:', err);
      if (!res.headersSent) jsonResponse(res, 500, { error: 'Internal server error' });
      else res.end();
    });
  });
  server.maxConnections = 64;
  server.keepAliveTimeout = 5_000;
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(options.port, options.hostname, () => resolve(server));
  });
}

function validateName(name) {
  // restrict file names to prevents directory traversal attacks using ../..\ or possibly unicode escape sequences
  if (typeof name === 'string' && /^[a-zA-Z0-9_-]+$/.test(name)) return true;
  return false;
}

module.exports = { startServer, ensureAdminToken };
