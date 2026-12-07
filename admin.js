const http = require('http');
const crypto = require('crypto');
const fs = require('fs').promises;
const path = require('path');
const { URL } = require('url');

const CLI_PATH = path.resolve(__dirname);

const ADMIN_HTML = path.join(CLI_PATH, 'admin.html');
const DEFAULT_BODY_LIMIT = 1024 * 1024;
const ADMIN_AUTH_MAX_FAILURES = 10;
const ADMIN_AUTH_LOCKOUT_MS = 5 * 60 * 1000;
const adminAuthFailures = new Map();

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
  if (typeof portOrOptions === 'object' && portOrOptions !== null) {
    return {
      port: portOrOptions.port ?? 3001,
      hostname: portOrOptions.hostname ?? '127.0.0.1',
      token: portOrOptions.token ?? null,
    };
  }

  return {
    port: portOrOptions ?? 3001,
    hostname: maybeOptions?.hostname ?? '127.0.0.1',
    token: maybeOptions?.token ?? null,
  };
}

function timingSafeMatch(actual = '', expected = '') {
  const actualBuffer = Buffer.from(String(actual));
  const expectedBuffer = Buffer.from(String(expected));
  if (actualBuffer.length !== expectedBuffer.length) return false;
  return crypto.timingSafeEqual(actualBuffer, expectedBuffer);
}

function hasValidAdminToken(req, token) {
  if (!token) return true;
  const authHeader = req.headers.authorization || '';
  const prefix = 'Bearer ';
  if (!authHeader.startsWith(prefix)) return false;
  return timingSafeMatch(authHeader.slice(prefix.length).trim(), token);
}

function hasValidAdminOrigin(req) {
  const origin = req.headers.origin;
  if (!origin) return true;
  try {
    return new URL(origin).origin === `http://${req.headers.host}`;
  } catch {
    return false;
  }
}

function resolveManagedPath(filePath, label) {
  const currentDir = getCurrentDir();
  const resolved = path.resolve(currentDir, filePath);
  if (!resolved.startsWith(currentDir + path.sep)) {
    throw Object.assign(new Error(`Invalid ${label} path`), { statusCode: 400 });
  }
  return resolved;
}

function getServiceFile(name) {
  if (!validateName(name)) {
    throw Object.assign(new Error('Invalid name'), { statusCode: 403 });
  }
  return path.join(getServicesDir(), `${name}.json`);
}

on('GET', '/', async (req, res) => {
  try {
    const content = await fs.readFile(ADMIN_HTML, 'utf8');
    res.writeHead(200, {
      'Content-Type': 'text/html',
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
      'X-Frame-Options': 'DENY',
      'Referrer-Policy': 'no-referrer',
    });
    res.end(content);
  } catch {
    res.writeHead(404, { 'Content-Type': 'text/plain' });
    res.end('Not found');
  }
});

on('GET', '/api/services', async (req, res) => {
  try {
    const servicesDir = getServicesDir();
    const files = await fs.readdir(servicesDir);
    const out = [];
    for (const f of files) {
      if (f.endsWith('.json')) {
        try {
          const text = await fs.readFile(path.join(servicesDir, f), 'utf8');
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

on('POST', '/api/services', async (req, res) => {
  let body;
  try {
    body = await parseBody(req);
  } catch (error) {
    return jsonResponse(res, error.statusCode || 400, { error: error.message || 'Invalid JSON' });
  }
  const { name, config } = body;
  if (!name || typeof config !== 'object' || config === null || Array.isArray(config)) {
    return jsonResponse(res, 400, { error: 'Missing name or invalid config' });
  }
  let file;
  try {
    file = getServiceFile(name);
  } catch (error) {
    return jsonResponse(res, error.statusCode || 400, { error: error.message });
  }
  try {
    await fs.access(file);
    return jsonResponse(res, 400, { error: 'Already exists' });
  } catch {}
  try {
    await fs.writeFile(file, JSON.stringify(config, null, 2));
    jsonResponse(res, 201, { name, config });
  } catch {
    jsonResponse(res, 500, { error: 'Could not create service' });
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
    const text = await fs.readFile(file, 'utf8');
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
    await fs.access(file);
  } catch {
    return jsonResponse(res, 404, { error: 'Not found' });
  }
	let body;
	try {
		body = await parseBody(req);
	} catch (error) {
		return jsonResponse(res, error.statusCode || 400, { error: error.message || 'Invalid JSON' });
	}
	const name = body.name;
	const cfg = body.config;
	if (!name || typeof cfg !== 'object' || cfg === null || Array.isArray(cfg)) {
		return jsonResponse(res, 400, { error: 'Missing name or invalid config' });
	}
	if (p.name === '_defaults' && name !== p.name) {
		return jsonResponse(res, 403, { error: 'Service defaults cannot be renamed' });
	}
	let destination;
	try {
		destination = getServiceFile(name);
	} catch (error) {
		return jsonResponse(res, error.statusCode || 400, { error: error.message });
	}
	if (destination !== file) {
		try {
			await fs.access(destination);
			return jsonResponse(res, 409, { error: 'A service with that name already exists' });
		} catch (error) {
			if (error.code !== 'ENOENT') {
				return jsonResponse(res, 500, { error: 'Could not check service name' });
			}
		}
	}
	try {
		await fs.writeFile(file, JSON.stringify(cfg, null, 2));
		if (destination !== file) await fs.rename(file, destination);
		jsonResponse(res, 200, { name, config: cfg });
	} catch {
		jsonResponse(res, 500, { error: 'Could not update service' });
	}
});

on('DELETE', '/api/services/:name', async (req, res, p) => {
	if (p.name === '_defaults') {
		return jsonResponse(res, 403, { error: 'Service defaults cannot be deleted' });
	}
	let file;
  try {
    file = getServiceFile(p.name);
  } catch (error) {
    return jsonResponse(res, error.statusCode || 400, { error: error.message });
  }
  try {
    await fs.unlink(file);
    res.writeHead(204);
    res.end();
  } catch {
    jsonResponse(res, 404, { error: 'Not found' });
  }
});

on('GET', '/api/config', async (req, res) => {
  try {
    const text = await fs.readFile(getConfigFile(), 'utf8');
    const cfg = JSON.parse(text);
    jsonResponse(res, 200, cfg);
  } catch {
    jsonResponse(res, 500, { error: 'Could not read or invalid JSON' });
  }
});

on('PUT', '/api/config', async (req, res) => {
  let cfg;
  try {
    cfg = await parseBody(req);
    if (typeof cfg !== 'object' || cfg === null || Array.isArray(cfg)) {
      throw Object.assign(new Error('Config must be a JSON object'), { statusCode: 400 });
    }
    // validate whitelist and blacklist paths stay inside the working directory
    if (cfg.whitelist) {
      resolveManagedPath(cfg.whitelist, 'whitelist');
    }
    if (cfg.blacklist) {
      resolveManagedPath(cfg.blacklist, 'blacklist');
    }
  } catch (error) {
    return jsonResponse(res, error.statusCode || 400, { error: error.message || 'Invalid JSON' });
  }
  try {
    await fs.writeFile(getConfigFile(), JSON.stringify(cfg, null, 2));
    jsonResponse(res, 200, cfg);
  } catch {
    jsonResponse(res, 500, { error: 'Could not write config' });
  }
});

// whitelist endpoints
on('GET', '/api/whitelist', async (req, res) => {
  try {
    const cfgText = await fs.readFile(getConfigFile(), 'utf8');
    const cfg = JSON.parse(cfgText);
    if (!cfg.whitelist) throw Object.assign(new Error('No whitelist path configured'), { statusCode: 400 });
    const content = await fs.readFile(resolveManagedPath(cfg.whitelist, 'whitelist'), 'utf8');
    jsonResponse(res, 200, { path: cfg.whitelist, content });
  } catch (e) {
    jsonResponse(res, e.statusCode || 500, { error: e.message });
  }
});

on('PUT', '/api/whitelist', async (req, res) => {
  let body;
  try {
    body = await parseBody(req);
  } catch (error) {
    return jsonResponse(res, error.statusCode || 400, { error: error.message || 'Invalid JSON' });
  }
  if (typeof body.content !== 'string') {
    return jsonResponse(res, 400, { error: 'Whitelist content must be a string' });
  }
  try {
    const cfgText = await fs.readFile(getConfigFile(), 'utf8');
    const cfg = JSON.parse(cfgText);
    if (!cfg.whitelist) throw Object.assign(new Error('No whitelist path configured'), { statusCode: 400 });
    await fs.writeFile(resolveManagedPath(cfg.whitelist, 'whitelist'), body.content, 'utf8');
    jsonResponse(res, 200, { path: cfg.whitelist, content: body.content });
  } catch (e) {
    jsonResponse(res, e.statusCode || 500, { error: e.message });
  }
});

// blacklist endpoints
on('GET', '/api/blacklist', async (req, res) => {
  try {
    const cfgText = await fs.readFile(getConfigFile(), 'utf8');
    const cfg = JSON.parse(cfgText);
    if (!cfg.blacklist) throw Object.assign(new Error('No blacklist path configured'), { statusCode: 400 });
    const content = await fs.readFile(resolveManagedPath(cfg.blacklist, 'blacklist'), 'utf8');
    jsonResponse(res, 200, { path: cfg.blacklist, content });
  } catch (e) {
    jsonResponse(res, e.statusCode || 500, { error: e.message });
  }
});

on('PUT', '/api/blacklist', async (req, res) => {
  let body;
  try {
    body = await parseBody(req);
  } catch (error) {
    return jsonResponse(res, error.statusCode || 400, { error: error.message || 'Invalid JSON' });
  }
  if (typeof body.content !== 'string') {
    return jsonResponse(res, 400, { error: 'Blacklist content must be a string' });
  }
  try {
    const cfgText = await fs.readFile(getConfigFile(), 'utf8');
    const cfg = JSON.parse(cfgText);
    if (!cfg.blacklist) throw Object.assign(new Error('No blacklist path configured'), { statusCode: 400 });
    await fs.writeFile(resolveManagedPath(cfg.blacklist, 'blacklist'), body.content, 'utf8');
    jsonResponse(res, 200, { path: cfg.blacklist, content: body.content });
  } catch (e) {
    jsonResponse(res, e.statusCode || 500, { error: e.message });
  }
});

async function init() {
  await fs.mkdir(getServicesDir(), { recursive: true });
  try { await fs.access(getConfigFile()); }
  catch { await fs.writeFile(getConfigFile(), JSON.stringify({}, null, 2)); }
}

async function startServer(portOrOptions = 3001, maybeOptions) {
  const options = normalizeStartOptions(portOrOptions, maybeOptions);
  await init();
  const server = http.createServer((req, res) => {
    let u;
    try {
      u = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    } catch {
      return jsonResponse(res, 400, { error: 'Invalid request URL' });
    }

    if (u.pathname.startsWith('/api/') && options.token) {
      const clientIp = req.socket.remoteAddress || 'unknown';
      const lockoutMs = getAdminLockoutMs(clientIp);
      if (lockoutMs > 0) {
        const retryAfter = Math.max(1, Math.ceil(lockoutMs / 1000));
        res.writeHead(429, {
          'Content-Type': 'application/json',
          'Retry-After': String(retryAfter),
          'Cache-Control': 'no-store',
        });
        return res.end(JSON.stringify({ error: 'Too many failed authentication attempts' }, null, 2));
      }
      if (!hasValidAdminToken(req, options.token)) {
        const remaining = recordAdminAuthFailure(clientIp);
        if (remaining > 0) {
          const retryAfter = Math.max(1, Math.ceil(remaining / 1000));
          res.writeHead(429, {
            'Content-Type': 'application/json',
            'Retry-After': String(retryAfter),
            'Cache-Control': 'no-store',
          });
          return res.end(JSON.stringify({ error: 'Too many failed authentication attempts' }, null, 2));
        }
        res.writeHead(401, {
          'Content-Type': 'application/json',
          'WWW-Authenticate': 'Bearer realm="reverse-proxy-admin"',
          'Cache-Control': 'no-store',
        });
        return res.end(JSON.stringify({ error: 'Unauthorized' }, null, 2));
      }
      adminAuthFailures.delete(clientIp);
    }

    if (u.pathname.startsWith('/api/') && ['POST', 'PUT', 'DELETE'].includes(req.method)) {
      if (!hasValidAdminOrigin(req)) {
        return jsonResponse(res, 403, { error: 'Cross-origin request denied' });
      }
      if (['POST', 'PUT'].includes(req.method)) {
        const contentType = (req.headers['content-type'] || '').split(';', 1)[0].trim().toLowerCase();
        if (contentType !== 'application/json') {
          return jsonResponse(res, 415, { error: 'Content-Type must be application/json' });
        }
      }
    }

    (async () => {
      for (const r of routes) {
        if (req.method === r.method) {
          const m = u.pathname.match(r.regex);
          if (m) {
            const params = {};
            r.names.forEach((n, i) => params[n] = m[i + 1]);
            await r.handler(req, res, params);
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
  server.requestTimeout = 15_000;
  server.headersTimeout = 10_000;
  server.keepAliveTimeout = 5_000;
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(options.port, options.hostname, () => resolve(server));
  });
}

function validateName(name) {
  // restrict file names to prevents directory traversal attacks using ../..\ or possibly unicode escape sequences
  if (/^[a-zA-Z0-9_-]+$/.test(name)) return true;
  return false;
}

module.exports = { startServer };
