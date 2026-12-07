#!/usr/bin/env node
const net = require("net");
const tls = require("tls");
const crypto = require("crypto");
const path = require('path');
const fs = require("fs");
const adminServer = require("./admin");
const {
  requestLineRegex,
  hostnameRegex,
  LogFlag,
  readJson,
  parseTxtFile,
  ipMatch,
  getHeaders,
  findService,
  formatString,
  parseCookies,
  stringifyCookies,
  objectDefaults,
  FileWatcher,
  createLiveFileMap,
  getHeader,
  setHeader,
  timestamp,
  defaults,
  copyRecursiveSync,
  dedent,
} = require("./utils");

const CLINAME = 'proxy-cli';
const EXAMPLE_DIR = path.join(__dirname, "example");
const HEADER_SEPARATOR = Buffer.from('\r\n\r\n');
const MAX_REQUEST_HEADER_BYTES = 64 * 1024;
const MAX_AUTH_BODY_BYTES = 8 * 1024;
const MAX_AUTH_SESSIONS = 10_000;
const MAX_RATE_LIMIT_ENTRIES = 10_000;
const DEFAULT_HEADER_TIMEOUT_MS = 15_000;
const DEFAULT_SOCKET_IDLE_TIMEOUT_MS = 60_000;
const DEFAULT_MAX_CONNECTIONS = 512;
const DEFAULT_AUTH_MAX_FAILURES = 10;
const DEFAULT_AUTH_LOCKOUT_MS = 5 * 60 * 1000;
const HOP_BY_HOP_HEADERS = [
  "Connection",
  "Keep-Alive",
  "Proxy-Authenticate",
  "Proxy-Authorization",
  "Proxy-Connection",
  "TE",
  "Trailer",
  "Transfer-Encoding",
  "Upgrade",
];

global.LOG = LogFlag([
  "PROXY_ERROR",
  "PROXY_WARN",
  "PROXY_INFO",
  "PROXY_DEBUG",
  "AUTH_DEBUG",
  "AUTH_ERROR",
  "AUTH_DENIED",
  "AUTH_GRANTED",
  "SERVICE_ERROR",
  "SERVICE_WARN",
  "SERVICE_INFO",
  "SERVICE_DEBUG",
  "CONNECTION_ERROR",
  "CONNECTION_REFUSED",
  "CONNECTION_INFO",
  "CONNECTION_ACCEPTED",
  "CONNECTION_DEBUG",
]);

// Global variables
let proxyServer;            // proxy server instance
let adminServerInstance;    // admin server instance
let proxyConfig = {};       // Proxy global config (config.json)
let serviceDefaults = {};   // Services default config (services/_defaults.json)
let fw = new FileWatcher(); // used to watch global files (config, html, ip lists)
let services = new Map();   // used to watch services/*.json, but they are dynamically maped to this map (live reloaded, included, removed)
let globalWhitelist;
let globalBlacklist;
const authSessions = new Map();
const authRateLimits = new Map();
let defaultAuthHtmlFile = ""; // Initialize defaultAuthHtmlFile

function isLoopbackHost(hostname) {
  return ['127.0.0.1', '::1', 'localhost'].includes(hostname);
}

function timingSafeEqualString(a, b) {
  const bufA = Buffer.from(String(a));
  const bufB = Buffer.from(String(b));
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function escapeHtml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/\\/g, "&#92;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function loadIpListFile(filePath) {
  if (filePath.endsWith(".json")) {
    const parsed = readJson(filePath);
    if (!Array.isArray(parsed)) throw new Error("IP list JSON must be an array");
    return parsed;
  }
  return parseTxtFile(fs.readFileSync(filePath, "utf-8"));
}

function pruneExpiredSessions(now = Date.now()) {
  for (const [token, session] of authSessions.entries()) {
    if (session.expiresAt <= now) authSessions.delete(token);
  }
  while (authSessions.size >= MAX_AUTH_SESSIONS) {
    const oldestKey = authSessions.keys().next().value;
    if (oldestKey === undefined) break;
    authSessions.delete(oldestKey);
  }
}

function getAuthLockoutRemainingMs(clientKey, now = Date.now()) {
  const entry = authRateLimits.get(clientKey);
  if (!entry) return 0;
  if (entry.lockoutUntil > now) return entry.lockoutUntil - now;
  const windowMs = Number(proxyConfig.authLockoutMs) > 0 ? Number(proxyConfig.authLockoutMs) : DEFAULT_AUTH_LOCKOUT_MS;
  if (now - entry.windowStart > windowMs) {
    authRateLimits.delete(clientKey);
  }
  return 0;
}

function recordAuthFailure(clientKey, now = Date.now()) {
  const maxFailures = Number(proxyConfig.authMaxFailures) > 0 ? Number(proxyConfig.authMaxFailures) : DEFAULT_AUTH_MAX_FAILURES;
  const windowMs = Number(proxyConfig.authLockoutMs) > 0 ? Number(proxyConfig.authLockoutMs) : DEFAULT_AUTH_LOCKOUT_MS;
  if (authRateLimits.size >= 1000) {
    for (const [k, v] of authRateLimits.entries()) {
      if (v.lockoutUntil <= now && now - v.windowStart > windowMs) authRateLimits.delete(k);
    }
    while (authRateLimits.size >= MAX_RATE_LIMIT_ENTRIES) {
      const oldestKey = authRateLimits.keys().next().value;
      if (oldestKey === undefined) break;
      authRateLimits.delete(oldestKey);
    }
  }
  let entry = authRateLimits.get(clientKey);
  if (!entry || now - entry.windowStart > windowMs) {
    entry = { count: 0, windowStart: now, lockoutUntil: 0 };
  }
  entry.count += 1;
  if (entry.count >= maxFailures) {
    entry.lockoutUntil = now + windowMs;
  }
  authRateLimits.set(clientKey, entry);
  return entry.lockoutUntil > now ? entry.lockoutUntil - now : 0;
}

function clearAuthFailures(clientKey) {
  authRateLimits.delete(clientKey);
}

function stripHopByHopHeaders(headers) {
  const connectionHeader = getHeader(headers, "Connection");
  if (connectionHeader) {
    connectionHeader.split(",").map(s => s.trim()).filter(Boolean).forEach(name => {
      setHeader(headers, name);
    });
  }
  HOP_BY_HOP_HEADERS.forEach(name => setHeader(headers, name));
}

function main() {
  const args = process.argv.slice(2);
  const command = args[0];

  if (args.length === 0 || args.includes("--help")) {
    displayHelp();
    process.exit(0);
  }
  else if (command === "create") {
    scaffoldServer();
    process.exit(0);
  }
  else if (command === "start") {
    startProxy();
    // Start admin server
    if (proxyConfig.adminPort) {
      const adminHostname = proxyConfig.adminHostname || '127.0.0.1';
      const adminToken = proxyConfig.adminToken || null;
      if (!adminToken && !isLoopbackHost(adminHostname)) {
        LOG.PROXY_ERROR && console.error(timestamp(), `[ADMIN_SERVER] Refusing to expose the admin server on ${adminHostname}:${proxyConfig.adminPort} without adminToken.`);
      } else {
        LOG.PROXY_INFO && console.log(timestamp(), `[ADMIN_SERVER] Starting admin server on ${adminHostname}:${proxyConfig.adminPort}...`);
        adminServer.startServer({
          port: proxyConfig.adminPort,
          hostname: adminHostname,
          token: adminToken,
        }).then(server => {
          adminServerInstance = server;
        }).catch(err => {
          LOG.PROXY_ERROR && console.error(timestamp(), `[ADMIN_SERVER] Failed to start admin server:`, err);
        });
      }
    }
  }
  else {
    console.error("Unknown command:", command);
    displayHelp();
    process.exit(1);
  }
}

function displayHelp() {
  console.log(`
    Usage: ${CLINAME} <command>

    Commands:
      start   Start the proxy server
      create  Scaffolds a new server setup in an empty folder
      --help  Show this help message
  `);
}

function scaffoldServer() {
  const os = require("os");
  console.log("Scaffolding new server...");

  if (!fs.existsSync(EXAMPLE_DIR)) {
    console.error("Error! The Example directory doesn't exist.", EXAMPLE_DIR);
    process.exit(1);
  }

  const excludedFiles = {
    darwin: ["start.bat", "start.sh"],
    linux: ["start.bat", "start.command"],
    win32: ["start.command", "start.sh"]
  }[os.platform()] || [];

  let conflict = false;
  fs.readdirSync(EXAMPLE_DIR).forEach(file => {
    const src = path.join(EXAMPLE_DIR, file);
    const dest = path.join(process.cwd(), file);
    if (['.DS_Store', 'Thumbs.db', 'desktop.ini', ...excludedFiles].includes(file)) return;
    if (fs.existsSync(dest) && !fs.statSync(dest).isDirectory()) {
      console.warn(`File already exists and would be overwritten: ${file}`);
      conflict = true;
    }
  });

  if (conflict) {
    console.log(`Aborted.`);
    return;
  }

  fs.readdirSync(EXAMPLE_DIR).forEach(file => {
    const src = path.join(EXAMPLE_DIR, file);
    const dest = path.join(process.cwd(), file);
    if (['.DS_Store', 'Thumbs.db', 'desktop.ini', ...excludedFiles].includes(file)) return;
    copyRecursiveSync(src, dest);
    console.log(`Copied: ${file}`);
  });

  console.log("Server scaffolding complete.\n");
  console.log(" - Edit files, see readme file for instructions");
  console.log(` - To start the server run \`${CLINAME} start\``);
}

function startProxy() {
  console.log("Starting proxy server...");

  // Proxy Configuration
  fw.watch("config.json", (json, filename) => {
    proxyConfig = json;
    LOG.PROXY_INFO && console.log(timestamp(), `[PROXY_CONFIG] Loaded Proxy Config (${filename})`);

    // set log level
    try {
      if (typeof proxyConfig.logLevel === 'number') LOG.setLevel(proxyConfig.logLevel);
      if (typeof proxyConfig.logLevel === 'object') Object.entries(proxyConfig.logLevel).forEach(([level, b]) => LOG.toggleLevel(level, b));
    } catch (err) {
      LOG.PROXY_ERROR && console.error(timestamp(), `[PROXY_CONFIG_ERROR] Failed to configure log level.`, String(err));
    }
  });

  // Auth page html
  fw.watch(path.join(__dirname, "auth.html"), file => {
    defaultAuthHtmlFile = file;
    LOG.PROXY_DEBUG && console.log(timestamp(), "[PROXY_CONFIG] Loaded authorization HTML");
  });

  // Global black/white list
  if (proxyConfig.blacklist) fw.watch(proxyConfig.blacklist, file => {
    globalBlacklist = parseTxtFile(file);
    LOG.PROXY_INFO && console.log(timestamp(), "[PROXY_CONFIG] Loaded global blacklist", `(${globalBlacklist.length} entries)`);
  });
  if (proxyConfig.whitelist) fw.watch(proxyConfig.whitelist, file => {
    globalWhitelist = parseTxtFile(file);
    LOG.PROXY_INFO && console.log(timestamp(), "[PROXY_CONFIG] Loaded global whitelist", `(${globalWhitelist.length} entries)`);
  });

  // Defaults for services
  fw.watch("./services/_defaults.json", (json, filename) => {
    serviceDefaults = json;
    LOG.SERVICE_INFO && console.log(timestamp(), `[PROXY_CONFIG] Loaded serviceDefaults config (${filename})`);
  });

  // Dynamically load services into a map that is live reloaded
  services = createLiveFileMap('./services/*.json', (service, key, filename) => {
    LOG.SERVICE_INFO && console.log(timestamp(), "[SERVICE_INFO] Loaded service:", key);
    LOG.SERVICE_DEBUG && console.log(service);
    return service;
  });
  services.watch();

  // Start proxy server
  proxyServer = (proxyConfig.tls ? tls : net).createServer({
    key: proxyConfig.tls ? fs.readFileSync(proxyConfig.key) : undefined,
    cert: proxyConfig.tls ? fs.readFileSync(proxyConfig.cert) : undefined,
    ...proxyConfig.additionalProxyServerOptions
  });
  proxyServer.maxConnections = Number(proxyConfig.maxConnections) > 0 ? Number(proxyConfig.maxConnections) : DEFAULT_MAX_CONNECTIONS;
  proxyServer.on(proxyConfig.tls ? "secureConnection" : "connection", connectionHandler);
  proxyServer.listen(proxyConfig.port, proxyConfig.hostname, () => {
    LOG.PROXY_INFO && displaySummary();
    LOG.PROXY_INFO && console.log(timestamp(), '[PROXY_INFO] Proxy started...');
  });

  process.on("SIGINT", shutdownProxy);
  process.on("SIGTERM", shutdownProxy);
}

function displaySummary() {
  console.log(dedent(`
    ================================================================================
      REVERSE PROXY SERVER SUMMARY
    ================================================================================

    Proxy Listening on:
      Hostname: ${proxyConfig.hostname || "0.0.0.0"}
      Port: ${proxyConfig.port || 80}
      
      TLS: ${proxyConfig.tls ? "Enabled (Serving HTTPS)" : "Not enabled (Serving HTTP)"}
        - Key: ${proxyConfig.key || "Not Provided"}
        - Certificate: ${proxyConfig.cert || "Not Provided"}
    
    Logging Level: ${LOG.currentLevel}

    Global Whitelist: ${globalWhitelist?.length ?? 'Not Configured'} entries
    Global Blacklist: ${globalBlacklist?.length ?? 'Not Configured'} entries

    Registered Services: (${services.size} services)
    --------------------------------------------------------------------------------
  `));
  services.forEach((service, key) => {
    let credentialType = "None";
    if (service.auth) {
      if (service.authPassword && typeof service.authPassword === "string") credentialType = "Password";
      else if (Array.isArray(service.authPassword)) credentialType = "Multiple Passwords";
      else if (typeof service.authPassword === "object") credentialType = "Multiple Username:Password";
    }
    console.log(dedent(`
      ${key}:
        Hostnames:  ${(service.proxyHostnames || []).join(", ")}
        Target:     ${service.serverHostname}:${service.serverPort}
        TLS:        ${service.useTls ? "Enabled (https)" : "Disabled"}
        Auth:       ${service.auth ? `Protected (${service.authType})` : "PUBLIC"}
        Credential: ${credentialType}
    `));
  });
  console.log('='.repeat(80));
}


function connectionHandler(proxyConnection) {
  const ip = proxyConnection.remoteAddress?.split("::ffff:")[1] || proxyConnection.remoteAddress;

  if (!ip) {
    LOG.CONNECTION_ERROR && console.error(timestamp(), `[CONNECTION_ERROR] No IP?!`, proxyConnection.remoteAddress);
    return proxyConnection.destroy(); // Why does this happen sometimes?
  }

  // Global Blacklist
  if (globalBlacklist && ipMatch(ip, globalBlacklist)) {
    LOG.CONNECTION_REFUSED && console.log(timestamp(), `🖥 ${ip}`, `[CONNECTION_BLOCKED_BLACKLISTED] Blacklisted attempted to connect!`);
    return proxyConnection.destroy();
  }
  // Global Whitelist
  if (globalWhitelist && !ipMatch(ip, globalWhitelist)) {
    LOG.CONNECTION_REFUSED && console.log(timestamp(), `🖥 ${ip}`, `[CONNECTION_BLOCKED_UNWHITELISTED] Unwhitelisted attempted to connect!`);
    return proxyConnection.destroy();
  }

  let connectionToService;
  let headerBuffer = Buffer.alloc(0);
  let headerParsed = false;
  let remainingBodyBytes = 0;
  let pendingAuthPost = null;

  const headerTimeoutMs = Number(proxyConfig.headerTimeoutMs) > 0 ? Number(proxyConfig.headerTimeoutMs) : DEFAULT_HEADER_TIMEOUT_MS;
  const idleTimeoutMs = Number(proxyConfig.socketIdleTimeoutMs) > 0 ? Number(proxyConfig.socketIdleTimeoutMs) : DEFAULT_SOCKET_IDLE_TIMEOUT_MS;
  proxyConnection.setTimeout(headerTimeoutMs, () => {
    LOG.CONNECTION_REFUSED && console.log(timestamp(), `🖥 ${ip}`, `[CONNECTION_TIMEOUT] Connection timed out.`);
    destroyBothConnections();
  });

  proxyConnection.on("data", data => {
    if (headerParsed) {
      if (remainingBodyBytes <= 0) {
        LOG.CONNECTION_REFUSED && console.log(timestamp(), `🖥 ${ip}`, `[CONNECTION_REFUSED_EXTRA_REQUEST_DATA] Multiple requests per connection are not allowed.`);
        return destroyBothConnections();
      }
      if (data.length > remainingBodyBytes) {
        LOG.CONNECTION_REFUSED && console.log(timestamp(), `🖥 ${ip}`, `[CONNECTION_REFUSED_PIPELINED_REQUEST] Request body exceeded declared Content-Length.`);
        return destroyBothConnections();
      }
      remainingBodyBytes -= data.length;
      if (pendingAuthPost) {
        pendingAuthPost.chunks.push(data);
        if (remainingBodyBytes === 0) {
          const authHandler = pendingAuthPost.finish;
          const bodyBuffer = Buffer.concat(pendingAuthPost.chunks);
          pendingAuthPost = null;
          authHandler(bodyBuffer);
        }
        return;
      }
      return writeServerConnection(data);
    }

    headerBuffer = Buffer.concat([headerBuffer, data]);
    const idx = headerBuffer.indexOf(HEADER_SEPARATOR);
    if (idx === -1) {
      if (headerBuffer.length > MAX_REQUEST_HEADER_BYTES) {
        LOG.CONNECTION_REFUSED && console.log(timestamp(), `🖥 ${ip}`, `[CONNECTION_REFUSED_HEADER_TOO_LARGE] Request headers exceeded ${MAX_REQUEST_HEADER_BYTES} bytes.`);
        return destroyBothConnections();
      }
      return;
    }

    const rawHeadersBuffer = headerBuffer.subarray(0, idx);
    const rawDataBuffer = headerBuffer.subarray(idx + HEADER_SEPARATOR.length);
    if (rawHeadersBuffer.length > MAX_REQUEST_HEADER_BYTES) {
      LOG.CONNECTION_REFUSED && console.log(timestamp(), `🖥 ${ip}`, `[CONNECTION_REFUSED_HEADER_TOO_LARGE] Request headers exceeded ${MAX_REQUEST_HEADER_BYTES} bytes.`);
      return destroyBothConnections();
    }
    headerBuffer = Buffer.alloc(0);

    const rawHeaders = rawHeadersBuffer.toString("latin1");
    const splitHeaders = rawHeaders.split('\r\n');
    const rawRequestLine = splitHeaders.splice(0, 1)[0];
    if (!rawRequestLine || /[\r\n\x00]/.test(rawRequestLine)) {
      LOG.CONNECTION_REFUSED && console.log(timestamp(), `🖥 ${ip}`, `[CONNECTION_REFUSED_INVALID_REQUEST_LINE] Invalid characters in request line.`);
      return destroyBothConnections();
    }
    let [requestLine, method, uri, httpVer] = rawRequestLine.match(requestLineRegex) || []; // Get and remove request line from headers

    if (requestLine) {
      // Get headers
      const headers = getHeaders(splitHeaders);
      if (!headers) {
        LOG.CONNECTION_REFUSED && console.log(timestamp(), `🖥 ${ip}`, `[CONNECTION_REFUSED_INVALID_HEADER] Malformed or duplicate headers are not accepted.`);
        return destroyBothConnections();
      }
      const transferEncoding = getHeader(headers, "Transfer-Encoding");
      if (transferEncoding) {
        LOG.CONNECTION_REFUSED && console.log(timestamp(), `🖥 ${ip}`, `[CONNECTION_REFUSED_TRANSFER_ENCODING] Transfer-Encoding is not supported safely by this proxy.`);
        return proxyConnection.end(
          `${httpVer} 501 Not Implemented\r\n` +
          `Connection: close\r\n` +
          `Content-Length: 0\r\n` +
          `\r\n`
        );
      }

      const contentLengthHeader = getHeader(headers, "Content-Length");
      const contentLength = contentLengthHeader === undefined ? 0 : Number(contentLengthHeader);
      if (!Number.isSafeInteger(contentLength) || (contentLengthHeader !== undefined && !/^(0|[1-9][0-9]*)$/.test(contentLengthHeader))) {
        LOG.CONNECTION_REFUSED && console.log(timestamp(), `🖥 ${ip}`, `[CONNECTION_REFUSED_INVALID_CONTENT_LENGTH] Invalid Content-Length "${contentLengthHeader}".`);
        return destroyBothConnections();
      }
      if (rawDataBuffer.length > contentLength) {
        LOG.CONNECTION_REFUSED && console.log(timestamp(), `🖥 ${ip}`, `[CONNECTION_REFUSED_PIPELINED_REQUEST] Multiple requests in a single client packet are not allowed.`);
        return destroyBothConnections();
      }
      remainingBodyBytes = contentLength - rawDataBuffer.length;
      headerParsed = true;
      proxyConnection.setTimeout(idleTimeoutMs);

      let realIp = serviceDefaults.realIpHeader ? getHeader(headers, serviceDefaults.realIpHeader) : null;
      let ipFormatted = realIp ? `🏛️ ${ip} 🖥 ${realIp}` : `🖥 ${ip}`;

      // Get hostname
      const [, hostname] = getHeader(headers, "Host")?.trim().match(hostnameRegex) || [];
      if (!hostname) {
        LOG.CONNECTION_REFUSED && console.log(timestamp(), ipFormatted, `[CONNECTION_REFUSED_NO_HOST] tried to connect without 'host' header`);
        return proxyConnection.destroy();
      }

      // Find service to handle this request using wildcard matching.
      let serviceResult = findService(services, hostname);
      if (!serviceResult) {
        LOG.CONNECTION_REFUSED && console.log(timestamp(), ipFormatted, '→', hostname, `[PROXY_SERVICE_NOT_FOUND] tried to reach unknown hostname ${hostname}`);
        return proxyConnection.destroy();
      }
      const service = serviceResult;

      if (service.enabled === false) {
        LOG.CONNECTION_REFUSED && console.log(timestamp(), ipFormatted, '→', hostname, `[PROXY_SERVICE_DISABLED] tried to reach a disabled service at ${hostname}`);
        return proxyConnection.destroy();
      }

      // Make service options inherit default options
      const serviceOptions = objectDefaults(service, serviceDefaults || {});

      // Get real IP (if using some sort of proxy like Cloudflare)
      realIp = serviceOptions.realIpHeader ? getHeader(headers, serviceOptions.realIpHeader) : null;
      ipFormatted = realIp ? `🏛️ ${ip} 🖥 ${realIp}` : `🖥 ${ip}`;

      // Make sure using supported version
      if (serviceOptions.supportedVersions && !serviceOptions.supportedVersions.includes(httpVer)) {
        LOG.CONNECTION_REFUSED && console.log(timestamp(), ipFormatted, '→', hostname, `[CONNECTION_UNSUPPORTED_VERSION] using unsupported version ${httpVer}`);
        return proxyConnection.destroy();
      }

      // Check whitelist/blacklist again with custom options
      // Whitelist
      if (serviceOptions.whitelist && serviceOptions.whitelist !== serviceDefaults.whitelist) {
        let whitelist;
        try {
          whitelist = loadIpListFile(serviceOptions.whitelist);
        } catch (err) {
          LOG.SERVICE_ERROR && console.error(timestamp(), ipFormatted, '→', hostname, `[SERVICE_WHITELIST_ERROR] Failed to load whitelist "${serviceOptions.whitelist}":`, err.message);
          return proxyConnection.destroy();
        }
        if (!ipMatch(ip, whitelist)) {
          LOG.CONNECTION_REFUSED && console.log(timestamp(), ipFormatted, '→', hostname, `[CONNECTION_REFUSED_UNWHITELISTED] Unwhitelisted attempted to connect!`);
          return proxyConnection.destroy();
        }
      }
      // Blacklist
      if (serviceOptions.blacklist && serviceOptions.blacklist !== serviceDefaults.blacklist) {
        let blacklist;
        try {
          blacklist = loadIpListFile(serviceOptions.blacklist);
        } catch (err) {
          LOG.SERVICE_ERROR && console.error(timestamp(), ipFormatted, '→', hostname, `[SERVICE_BLACKLIST_ERROR] Failed to load blacklist "${serviceOptions.blacklist}":`, err.message);
          return proxyConnection.destroy();
        }
        if (ipMatch(ip, blacklist)) {
          LOG.CONNECTION_REFUSED && console.log(timestamp(), ipFormatted, '→', hostname, `[CONNECTION_REFUSED_BLACKLISTED] Blacklisted attempted to connect!`);
          return proxyConnection.destroy();
        }
      }

      let attemptedCredential = false;

      // Service requires authorization
      if (serviceOptions.auth) {
        if (!serviceOptions.authPassword) {
          LOG.AUTH_ERROR && console.error(timestamp(), ipFormatted, '→', hostname, `[AUTH_REFUSED_MISSING_CONFIG] Error Service misconfigured! Auth is enabled but password is empty!`);
          return proxyConnection.destroy();
        }

        // Only trust realIpHeader for rate-limiting when a global whitelist restricts direct connections to trusted proxies.
        const rateLimitKey = (globalWhitelist && realIp) ? `${realIp}` : `${ip}`;
        const lockoutMs = getAuthLockoutRemainingMs(rateLimitKey);
        if (lockoutMs > 0) {
          const retryAfter = Math.max(1, Math.ceil(lockoutMs / 1000));
          LOG.AUTH_DENIED && console.log(timestamp(), ipFormatted, '→', hostname, `[AUTH_RATE_LIMITED] Too many failed auth attempts; retry after ${retryAfter}s`);
          return proxyConnection.end(
            `${httpVer} 429 Too Many Requests\r\n` +
            `Retry-After: ${retryAfter}\r\n` +
            `Connection: close\r\n` +
            `Content-Length: 0\r\n\r\n`
          );
        }

        const configuredAuthTypes = Array.isArray(serviceOptions.authType) ? serviceOptions.authType : [serviceOptions.authType];
        if (configuredAuthTypes.some(type => ["form", "cookies"].includes(String(type).toLowerCase())) && method === "POST" && uri.startsWith("/proxy_authentication")) {
          if (contentLength > MAX_AUTH_BODY_BYTES) {
            LOG.CONNECTION_REFUSED && console.log(timestamp(), ipFormatted, '→', hostname, `[AUTH_REFUSED_BODY_TOO_LARGE] Auth form body exceeded ${MAX_AUTH_BODY_BYTES} bytes.`);
            return proxyConnection.end(
              `${httpVer} 413 Payload Too Large\r\n` +
              `Connection: close\r\n` +
              `Content-Length: 0\r\n\r\n`
            );
          }

          const finishFormAuth = (bodyBuffer) => {
            const form = new URLSearchParams(bodyBuffer.toString("utf8"));
            const username = form.get(`proxy_username_${hostname}`) || "";
            const password = form.get(`proxy_password_${hostname}`) || "";
            const credential = username ? `${username}:${password}` : password;
            if (testCredentials(serviceOptions, credential)) {
              clearAuthFailures(rateLimitKey);
              const maxAge = Number(serviceOptions.cookieMaxAge) > 0 ? Number(serviceOptions.cookieMaxAge) : 86400;
              if (authSessions.size >= 1000) pruneExpiredSessions();
              const token = crypto.randomBytes(32).toString("base64url");
              authSessions.set(token, {
                hostname,
                passwordConfig: JSON.stringify(serviceOptions.authPassword),
                expiresAt: Date.now() + (maxAge * 1000),
              });
              const secure = proxyConfig.tls ? "; Secure" : "";
              LOG.AUTH_GRANTED && console.log(timestamp(), ipFormatted, '→', hostname, `[AUTH_GRANTED] Authenticated via form`);
              return proxyConnection.end(
                `${httpVer} 302 Found\r\n` +
                `Location: /\r\n` +
                `Set-Cookie: ${serviceOptions.authCookie}=${token}; Path=/; Max-Age=${maxAge}; HttpOnly; SameSite=Lax${secure}\r\n` +
                `Connection: close\r\n` +
                `Content-Length: 0\r\n\r\n`
              );
            }
            const remainingLockout = recordAuthFailure(rateLimitKey);
            LOG.AUTH_DENIED && console.log(timestamp(), ipFormatted, '→', hostname, `[AUTH_DENIED] Invalid form credentials`);
            if (remainingLockout > 0) {
              const retryAfter = Math.max(1, Math.ceil(remainingLockout / 1000));
              return proxyConnection.end(
                `${httpVer} 429 Too Many Requests\r\n` +
                `Retry-After: ${retryAfter}\r\n` +
                `Connection: close\r\n` +
                `Content-Length: 0\r\n\r\n`
              );
            }
            sendFormLoginPage();
          };

          if (remainingBodyBytes > 0) {
            pendingAuthPost = { chunks: [rawDataBuffer], finish: finishFormAuth };
            return;
          }
          return finishFormAuth(rawDataBuffer);
        }

        // Check authorization
        let authorized = false;
        attemptedCredential = false;
        const authTypes = Array.isArray(serviceOptions.authType) ? serviceOptions.authType : [serviceOptions.authType];
        for (let i = 0; i < authTypes.length; i++) {
          const isLast = i === authTypes.length - 1;
          authorized = checkAuthorization(String(authTypes[i]).toLowerCase(), isLast);
          if (authorized) {
            clearAuthFailures(rateLimitKey);
            LOG.AUTH_GRANTED && console.log(timestamp(), ipFormatted, '→', hostname, `[AUTH_GRANTED] Authenticated`);
            break;
          }
        }

        // Authorization DENIED!
        if (!authorized) {
          if (attemptedCredential) recordAuthFailure(rateLimitKey);
          LOG.AUTH_DENIED && console.log(timestamp(), ipFormatted, '→', hostname, `[AUTH_DENIED] Connection refused`);
          return;
        }

      }

      function sendFormLoginPage() {
        const simplePass = typeof serviceOptions.authPassword !== "object" || serviceOptions.authPassword === null || Array.isArray(serviceOptions.authPassword);
        const vars = {
          config: proxyConfig,
          serviceOptions: serviceOptions,
          cookieMaxAge: serviceOptions.cookieMaxAge,
          authCookie: escapeHtml(serviceOptions.authCookie),
          hostname: escapeHtml(hostname),
          ip: escapeHtml(realIp || ip),
          simplePass: simplePass,
        };
        const authHtml = formatString(defaultAuthHtmlFile, vars);
        proxyConnection.end(
          `${httpVer} 401 Unauthorized\r\n` +
          `Content-Type: text/html; charset=utf-8\r\n` +
          `Content-Length: ${Buffer.byteLength(authHtml)}\r\n` +
          `Connection: close\r\n` +
          `X-Frame-Options: DENY\r\n` +
          `X-Content-Type-Options: nosniff\r\n` +
          `Referrer-Policy: no-referrer\r\n` +
          `Cache-Control: no-cache, no-store, must-revalidate\r\n` +
          `Pragma: no-cache\r\n` +
          `Expires: 0\r\n` +
          `Service-Worker-Navigation-Preload: true\r\n` +
          `Clear-Site-Data: "cache", "executionContexts"\r\n` +
          `\r\n` +
          `${authHtml}`);
      }

      function checkAuthorization(authType, shouldSendFailResp) {

        if (authType === "form" || authType === "cookies") {
          const cookies = parseCookies(getHeader(headers, "Cookie") || "");
          const authCookie = cookies[serviceOptions.authCookie];
          const session = authSessions.get(authCookie);
          if (session && session.expiresAt <= Date.now()) {
            authSessions.delete(authCookie);
          } else if (session && session.hostname === hostname && session.passwordConfig === JSON.stringify(serviceOptions.authPassword)) {
            LOG.AUTH_DEBUG && console.log(timestamp(), ipFormatted, '→', hostname, `[AUTH_GRANTED_COOKIE] Authorized via cookie`);
            // Remove cookie before sending to server
            delete cookies[serviceOptions.authCookie];
            setHeader(headers, "Cookie", stringifyCookies(cookies));
            return true;
          }
          if (authCookie) attemptedCredential = true;
          if (shouldSendFailResp) {
            LOG.AUTH_DEBUG && console.log(timestamp(), ipFormatted, '→', hostname, `[AUTH_DENIED_COOKIE] Unauthorized. Serving login page`);
            sendFormLoginPage();
          }
          return false;
        }
        else if (authType === "basic") {
          // Authorize using WWW-Authenticate header
          const authHeader = getHeader(headers, "Authorization") || "";
          const token = authHeader.split(" ")[1] || "";
          const decodedCredentials = Buffer.from(token, "base64").toString();

          if (testCredentials(serviceOptions, decodedCredentials)) {
            LOG.AUTH_DEBUG && console.log(timestamp(), ipFormatted, '→', hostname, `[AUTH_GRANTED_WWW_AUTHENTICATE] Authorized via Authorization header`);
            setHeader(headers, "Authorization");
            return true;
          }
          if (authHeader) attemptedCredential = true;
          if (shouldSendFailResp) {
            LOG.AUTH_DEBUG && console.log(timestamp(), ipFormatted, '→', hostname, `[AUTH_DENIED_WWW_AUTHENTICATE] Unauthorized`);
            proxyConnection.end(
              `${httpVer} 401 Unauthorized\r\n` +
              `WWW-Authenticate: Basic\r\n` +
              `Content-Length: 0\r\n` +
              `Connection: close\r\n` +
              `Cache-Control: no-cache, no-store, must-revalidate\r\n` +
              `Pragma: no-cache\r\n` +
              `Expires: 0\r\n` +
              `Service-Worker-Navigation-Preload: true\r\n` +
              `Clear-Site-Data: "cache", "executionContexts"\r\n` +
              `\r\n`);
          }
          return false;
        }
        else if (authType === "custom-header") {
          const header = getHeader(headers, serviceOptions.customAuthHeader);
          
          if (testCredentials(serviceOptions, header)) {
            LOG.AUTH_DEBUG && console.log(timestamp(), ipFormatted, '→', hostname, `[AUTH_GRANTED_HEADER] Authorized via custom header ${serviceOptions.customAuthHeader}`);
            setHeader(headers, serviceOptions.customAuthHeader);
            return true;
          }
          if (header !== undefined) attemptedCredential = true;
          if (shouldSendFailResp) {
            LOG.AUTH_DEBUG && console.log(timestamp(), ipFormatted, '→', hostname, `[AUTH_DENIED_HEADER] Unauthorized. Missing header ${serviceOptions.customAuthHeader}`);
            proxyConnection.end(`${httpVer} 401 Unauthorized\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`);
          }
          return false;
        }

        LOG.AUTH_ERROR && console.error(timestamp(), ipFormatted, '→', hostname, `[AUTH_REFUSED_INVALID_CONFIG] Error Service misconfigured! "${authType}" is not a valid authType!`);
        proxyConnection.destroy();
        return false;
      }

      function testCredentials(serviceOptions, credential) {
        if (!credential) return false;

        let username = "";
        let password = credential;
        const index = credential.indexOf(":");
        if (index !== -1) {
          username = credential.slice(0, index);
          password = credential.slice(index + 1);
        }
        if (typeof serviceOptions.authPassword === "string") return timingSafeEqualString(password, serviceOptions.authPassword);
        if (Array.isArray(serviceOptions.authPassword)) return serviceOptions.authPassword.some(expected => timingSafeEqualString(password, expected));
        if (typeof serviceOptions.authPassword === 'object' && serviceOptions.authPassword !== null) {
          return Object.hasOwn(serviceOptions.authPassword, username) && timingSafeEqualString(password, serviceOptions.authPassword[username]);
        }
        return false;
      }

      // Is redirect
      if (serviceOptions.redirect) {
        const safeRedirect = String(serviceOptions.redirect).replace(/[\r\n\x00]/g, "");
        LOG.CONNECTION_INFO && console.log(timestamp(), ipFormatted, '→', hostname, `[REQUEST_REDIRECTED] redirected to ${safeRedirect}`);
        return proxyConnection.end(`${httpVer} 302 Found\r\nLocation: ${safeRedirect}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n`);
      }

      // Strip hop-by-hop headers (prevents h2c/Upgrade smuggling) and enforce Connection: close
      stripHopByHopHeaders(headers);
      setHeader(headers, "Connection", "close");
      Object.entries(serviceOptions.modifiedHeaders || {}).forEach(([header, value]) => {
        if (value === true) return;

        if (!value) {
          setHeader(headers, header);
        } else
          setHeader(headers, header, formatString(value, {
            proxyHostname: hostname, // OLD
            serverHostname: serviceOptions.serverHostname, // OLD
            serverPort: serviceOptions.serverPort, // OLD
            hostname,
            serverOptions: serviceOptions,
            headers,
            ip
          }));
      });

      // Is bypassed URI
      const bypassOptions = serviceOptions.uriBypass?.[uri];
      if (bypassOptions) {
        const bypassData = bypassOptions.data ?? "";
        const bypassHeaders = objectDefaults(bypassOptions.headers || {}, { "Content-Length": Buffer.byteLength(bypassData), "Connection": "close" });
        return proxyConnection.end(`${httpVer} ${bypassOptions.statusCode || 200} ${bypassOptions.statusMessage || ""}\r\n${Object.entries(bypassHeaders).map(i => `${i[0]}: ${i[1]}`).join("\r\n")}\r\n\r\n${bypassData}`);
      }

      // Reconstruct data
      const reconstructedData = Buffer.concat([
        Buffer.from(`${method} ${serviceOptions.forceUri || uri} ${httpVer}`), // Request line
        Buffer.from("\r\n"), // New line
        Buffer.from(Object.entries(headers).map(i => `${i[0]}: ${i[1]}`).join("\r\n"), "latin1"), // Headers
        Buffer.from("\r\n\r\n"), // New line before data
        rawDataBuffer // Data
      ]);

      // console.log(timestamp(), ipFormatted, '→', hostname, reconstructedData.toString());

      if (connectionToService && connectionToService.hostname!==hostname) {
        LOG.CONNECTION_ERROR && console.warn(timestamp(), "[SERVICE_CONNECTION_ERROR] Switching hosts mid connection",connectionToService.hostname, hostname);
        return destroyBothConnections();
      }

      if (!connectionToService) {
        // Connect to server
        LOG.CONNECTION_ACCEPTED && console.log(timestamp(), ipFormatted, '→', hostname, `[SERVICE_CONNECTION_STARTED] connecting to service...`);

        connectionToService = (serviceOptions.useTls ? tls : net).connect({
          host: serviceOptions.serverHostname,
          port: serviceOptions.serverPort,
          rejectUnauthorized: serviceOptions.rejectUnauthorized !== false,
          ...serviceOptions.additionalServerOptions
        });

        // Server events
        connectionToService.setTimeout(idleTimeoutMs, () => {
          LOG.CONNECTION_ERROR && console.error(timestamp(), "[SERVICE_CONNECTION_TIMEOUT] Upstream connection timed out.");
          destroyBothConnections();
        });
        connectionToService.on("data", i => writeProxyConnection(i));
        connectionToService.on("close", closeProxyConnection);
        connectionToService.on("end", () => closeProxyConnection());
        connectionToService.on("error", err => {
          LOG.CONNECTION_ERROR && console.error(timestamp(), "[SERVICE_CONNECTION_ERROR]", err);
          closeProxyConnection();
        });

        connectionToService.on("drain", () => proxyConnection.resume());
        connectionToService.hostname = hostname;
      }

      writeServerConnection(reconstructedData); // Write changed data if this buffer contains headers
    } else {
      LOG.CONNECTION_REFUSED && console.log(timestamp(), `🖥 ${ip}`, `[CONNECTION_REFUSED_INVALID_REQUEST_LINE] Failed to parse the request line.`);
      destroyBothConnections();
    }
  });

  // Proxy events
  proxyConnection.on("close", closeServerConnection);
  proxyConnection.on("end", closeServerConnection);
  proxyConnection.on("error", err => {
    LOG.PROXY_ERROR && console.error(timestamp(), `🖥 ${ip}`, "[PROXY_SERVER_ERROR]", err);
    closeServerConnection();
  });
  proxyConnection.on("drain", () => connectionToService?.resume());

  function destroyBothConnections() {
    closeServerConnection(true);
    closeProxyConnection(true);
  }
  function closeServerConnection(force = false) { if (connectionToService && !connectionToService.destroyed && !connectionToService.writableEnded) force ? connectionToService.destroy() : connectionToService.end() }
  function closeProxyConnection(force = false) { if (proxyConnection && !proxyConnection.destroyed && !proxyConnection.writableEnded) force ? proxyConnection.destroy() : proxyConnection.end() }
  function writeServerConnection(data) { if (connectionToService && !connectionToService.destroyed && !connectionToService.writableEnded) if (!connectionToService.write(data)) proxyConnection.pause() }
  function writeProxyConnection(data) { if (proxyConnection && !proxyConnection.destroyed && !proxyConnection.writableEnded) if (!proxyConnection.write(data)) connectionToService.pause() }
}

function shutdownProxy() {
  LOG.PROXY_INFO && console.log(timestamp(), "[PROXY_SHUTDOWN] Shutting down proxy...");
  proxyServer?.close();
  adminServerInstance?.close();
  services.unwatch?.();
  fw.unwatchAll();
  LOG.PROXY_INFO && console.log(timestamp(), "[PROXY_SHUTDOWN] Stopped.");
  process.exit(0);
}

main();
