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
  createIpMatcher,
  normalizeIp,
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
const WEBSOCKET_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const WEBSOCKET_REQUEST_HEADERS = new Set(["sec-websocket-key", "sec-websocket-version"]);
const WEBSOCKET_RESPONSE_HEADERS = new Set(["connection", "upgrade", "sec-websocket-accept", "content-length", "transfer-encoding"]);
const MAX_AUTH_BODY_BYTES = 8 * 1024;
const MAX_AUTH_SESSIONS = 10_000;
const MAX_RATE_LIMIT_ENTRIES = 10_000;
const DEFAULT_HEADER_TIMEOUT_MS = 15_000;
const DEFAULT_REQUEST_BODY_TIMEOUT_MS = 120_000;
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

const FRAMING_HEADERS = new Set(["host", "content-length", ...HOP_BY_HOP_HEADERS.map(name => name.toLowerCase())]);
const FORWARDING_HEADERS = [
  "Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Forwarded-Port",
  "X-Real-IP", "CF-Connecting-IP", "CF-Connecting-IPv6", "True-Client-IP", "X-Client-IP",
];
const HEADER_NAME = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;
const INVALID_HEADER_VALUE = /[^\t\x20-\x7e\x80-\xff]/;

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
const serviceIpListWatchers = new Map();
const serviceIpLists = new Map();
let services = new Map();   // used to watch services/*.json, but they are dynamically maped to this map (live reloaded, included, removed)
let globalWhitelist;
let globalBlacklist;
let isTrustedProxy;
const authSessions = new Map();
const authRateLimits = new Map();
const serviceIds = new WeakMap();
let defaultAuthHtmlFile = ""; // Initialize defaultAuthHtmlFile

function timingSafeEqualString(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || !b) return false;
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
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
  const entries = path.extname(filePath).toLowerCase() === ".json"
    ? readJson(filePath)
    : parseTxtFile(fs.readFileSync(filePath, "utf-8"));
  const matches = createIpMatcher(entries);
  return { size: entries.length, matches };
}

function watchIpListPath(absolutePath, reload, onError) {
  const parentDirectory = path.dirname(absolutePath);
  let watcher;

  function watchDirectory(directory) {
    // Watch the directory so replacing the list does not break the subscription.
    const entry = path.relative(directory, absolutePath).split(path.sep)[0];
    try {
      const current = fs.watch(directory, (event, filename) => {
        if (watcher !== current) return;
        if (filename && filename !== entry && filename !== path.basename(directory)) return;
        if (event === "rename" || !filename || directory !== parentDirectory) subscribe();
        else reload();
      });
      watcher = current;
      current.on("error", err => {
        if (watcher !== current) return;
        current.close();
        watcher = undefined;
        onError(err);
        const parent = path.dirname(directory);
        if (parent !== directory) watchDirectory(parent);
      });
      return true;
    } catch (err) {
      const parent = path.dirname(directory);
      if (parent !== directory && (err.code === "ENOENT" || err.code === "ENOTDIR")) {
        return watchDirectory(parent);
      }
      onError(err);
      return false;
    }
  }

  function subscribe() {
    watcher?.close();
    watcher = undefined;
    if (watchDirectory(parentDirectory)) reload();
  }

  subscribe();
  return () => {
    watcher?.close();
    watcher = undefined;
  };
}

function watchServiceIpList(file) {
  const absolutePath = path.resolve(file);
  let target;
  let closeTarget;
  let unavailable = false;

  function onError(err) {
    if (unavailable) return;
    unavailable = true;
    serviceIpLists.set(file, undefined);
    const reason = err instanceof SyntaxError ? "Invalid JSON" : (err.code || err.message);
    LOG.SERVICE_ERROR && console.error(timestamp(), "[SERVICE_IP_LIST_ERROR]", JSON.stringify(file),
      "is unavailable. Requests using this list will be refused.", reason);
  }

  function reload() {
    try {
      const list = loadIpListFile(file);
      serviceIpLists.set(file, list);
      if (unavailable) {
        unavailable = false;
        LOG.SERVICE_INFO && console.log(timestamp(), "[SERVICE_IP_LIST_RECOVERED]", JSON.stringify(file),
          "is available again. Entries:", list.size);
      }
    } catch (err) {
      onError(err);
    }
  }

  const close = watchIpListPath(absolutePath, () => {
    let nextTarget;
    try {
      nextTarget = path.resolve(path.dirname(absolutePath), fs.readlinkSync(absolutePath));
    } catch (err) {
      if (err.code !== "EINVAL" && err.code !== "ENOENT") return onError(err);
    }
    if (target === nextTarget) return reload();
    closeTarget?.();
    target = nextTarget;
    closeTarget = target && target !== absolutePath ? watchIpListPath(target, reload, onError) : undefined;
    if (!closeTarget) reload();
  }, onError);
  return () => {
    close();
    closeTarget?.();
  };
}

function refreshServiceIpListWatchers() {
  const paths = new Set();
  for (const config of [serviceDefaults, ...services.values()]) {
    for (const file of [config?.whitelist, config?.blacklist]) {
      if (typeof file === "string" && file) paths.add(file);
    }
  }

  for (const [file, close] of serviceIpListWatchers) {
    if (!paths.has(file)) {
      close();
      serviceIpListWatchers.delete(file);
      serviceIpLists.delete(file);
    }
  }

  for (const file of paths) {
    if (!serviceIpListWatchers.has(file)) serviceIpListWatchers.set(file, watchServiceIpList(file));
  }
}

function socketTimeout(value, fallback) {
  const ms = Number(value);
  return Number.isInteger(ms) && ms > 0 && ms <= 2 ** 31 - 1 ? ms : fallback;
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

function getConnectionTokens(headers) {
  return (getHeader(headers, "Connection") || "").toLowerCase().split(",").map(token => token.trim()).filter(Boolean);
}

function stripHopByHopHeaders(headers, connectionTokens) {
  for (const name of connectionTokens) {
    if (!FRAMING_HEADERS.has(name) && name !== "origin") setHeader(headers, name);
  }
  HOP_BY_HOP_HEADERS.forEach(name => setHeader(headers, name));
}

function isWebSocketResponse(lines, expectedAccept) {
  const handshakeLines = [];
  for (const line of lines) {
    if (!getHeaders([line])) return false;
    if (WEBSOCKET_RESPONSE_HEADERS.has(line.slice(0, line.indexOf(":")).toLowerCase())) handshakeLines.push(line);
  }
  const headers = getHeaders(handshakeLines);
  return headers && getConnectionTokens(headers).includes("upgrade") &&
    getHeader(headers, "Upgrade")?.toLowerCase() === "websocket" &&
    getHeader(headers, "Sec-WebSocket-Accept") === expectedAccept &&
    getHeader(headers, "Content-Length") === undefined && getHeader(headers, "Transfer-Encoding") === undefined;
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
      const configuredAdminSecret = (proxyConfig.adminPassword !== undefined && proxyConfig.adminPassword !== null && proxyConfig.adminPassword !== "")
        ? proxyConfig.adminPassword
        : proxyConfig.adminToken;
      adminServer.ensureAdminToken(configuredAdminSecret).then(({ token, generated, persisted }) => {
        if (generated) {
          proxyConfig.adminPassword = token;
          console.log(
            timestamp(),
            persisted
              ? "[ADMIN_SERVER] No adminPassword configured; generated a random password and saved it to config.json."
              : "[ADMIN_SERVER] No adminPassword configured; generated a temporary password for this session (could not save to config.json)."
          );
          console.log(timestamp(), "[ADMIN_SERVER] Admin password:", token);
        }
        return adminServer.startServer({
          port: proxyConfig.adminPort,
          hostname: proxyConfig.adminHostname,
          password: token,
          origin: proxyConfig.adminOrigin,
        });
      }).then(server => {
        adminServerInstance = server;
        LOG.PROXY_INFO && console.log(timestamp(), "[ADMIN_SERVER] Listening on", server.address());
      }).catch(err => {
        console.error(timestamp(), "[ADMIN_SERVER] Failed to start admin server:", err.message);
      });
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

  // Replace global configuration and its access lists as a single snapshot.
  const configFile = path.resolve("config.json");
  let listPaths = new Set();
  const watchOptions = { immediate: false, interval: 500, parseJson: false };
  function reloadConfig() {
    const config = readJson(configFile);
    if (!config || typeof config !== "object" || Array.isArray(config)) throw new Error("Invalid proxy configuration");
    const paths = [config.whitelist, config.blacklist].map(file => {
      if (file == null || file === "") return null;
      if (typeof file !== "string") throw new Error("Invalid global IP list path");
      const resolved = path.resolve(file);
      if (resolved === configFile) throw new Error("Global IP list cannot be config.json");
      return resolved;
    });
    const pendingPaths = new Set(paths.filter(Boolean));
    for (const file of pendingPaths) {
      if (!listPaths.has(file)) fw.watch(file, reloadAfterChange, { ...watchOptions, onError: reloadAfterChange });
    }
    const [whitelist, blacklist] = paths.map(file => file ? loadIpListFile(file) : undefined);
    const trustedIps = createIpMatcher(config.trustedProxyIps ?? []);
    for (const file of listPaths) if (!pendingPaths.has(file)) fw.unwatch(file);
    listPaths = pendingPaths;
    proxyConfig = config;
    globalWhitelist = whitelist;
    globalBlacklist = blacklist;
    isTrustedProxy = trustedIps;
    try {
      if (typeof config.logLevel === "number") LOG.setLevel(config.logLevel);
      else if (config.logLevel && typeof config.logLevel === "object") {
        Object.entries(config.logLevel).forEach(([level, enabled]) => LOG.toggleLevel(level, enabled));
      }
    } catch (err) {
      console.error(timestamp(), "[PROXY_CONFIG_ERROR] Failed to configure log level.", err.message);
    }
  }
  function reloadAfterChange() {
    try {
      reloadConfig();
      LOG.PROXY_INFO && console.log(timestamp(), "[PROXY_CONFIG] Reloaded global configuration and IP lists.");
    } catch (err) {
      console.error(timestamp(), "[PROXY_CONFIG_ERROR] Keeping the last valid access policy:", err.message);
    }
  }
  try {
    reloadConfig();
  } catch (err) {
    fw.unwatchAll();
    console.error(timestamp(), "[PROXY_CONFIG_ERROR] Refusing to start:", err.message);
    process.exit(1);
  }
  fw.watch(configFile, reloadAfterChange, { ...watchOptions, onError: reloadAfterChange });

  fw.watch(path.join(__dirname, "auth.html"), file => {
    defaultAuthHtmlFile = file;
    LOG.PROXY_DEBUG && console.log(timestamp(), "[PROXY_CONFIG] Loaded authorization HTML");
  });

  // Ensure services directory exists before loading defaults or watching service files
  const servicesDir = path.resolve("services");
  try {
    fs.mkdirSync(servicesDir, { recursive: true, mode: 0o700 });
    if (!fs.lstatSync(servicesDir).isDirectory()) {
      throw new Error("services path must be a directory");
    }
  } catch (err) {
    fw.unwatchAll();
    console.error(timestamp(), "[PROXY_CONFIG_ERROR] Refusing to start:", err.message);
    process.exit(1);
  }

  // Defaults for services
  fw.watch("./services/_defaults.json", (json, filename) => {
    serviceDefaults = json;
    refreshServiceIpListWatchers();
    LOG.SERVICE_INFO && console.log(timestamp(), `[PROXY_CONFIG] Loaded serviceDefaults config (${filename})`);
  });

  // Dynamically load services into a map that is live reloaded
  services = createLiveFileMap('./services/*.json', (service, key, filename) => {
    if (!service || typeof service !== "object" || Array.isArray(service)) {
      throw new Error("Service configuration must be an object");
    }
    serviceIds.set(service, key);
    LOG.SERVICE_INFO && console.log(timestamp(), "[SERVICE_INFO] Loaded service:", key);
    LOG.SERVICE_DEBUG && console.log(timestamp(), "[SERVICE_DEBUG] Loaded service file:", filename);
    return service;
  });
  refreshServiceIpListWatchers();
  services.watch(refreshServiceIpListWatchers);

  // Validate TLS credentials before creating the server
  let tlsOptions = {};
  if (proxyConfig.tls) {
    if (typeof proxyConfig.key !== "string" || !proxyConfig.key.trim() ||
        typeof proxyConfig.cert !== "string" || !proxyConfig.cert.trim()) {
      fw.unwatchAll();
      services.unwatch?.();
      for (const close of serviceIpListWatchers.values()) close();
      console.error(timestamp(), "[PROXY_CONFIG_ERROR] Refusing to start: TLS key and cert paths are required when tls is enabled.");
      process.exit(1);
    }
    try {
      tlsOptions = {
        key: fs.readFileSync(proxyConfig.key),
        cert: fs.readFileSync(proxyConfig.cert),
      };
    } catch (err) {
      fw.unwatchAll();
      services.unwatch?.();
      for (const close of serviceIpListWatchers.values()) close();
      console.error(timestamp(), "[PROXY_CONFIG_ERROR] Refusing to start: Failed to read TLS key or cert:", err.message);
      process.exit(1);
    }
  }

  // Start proxy server
  proxyServer = (proxyConfig.tls ? tls : net).createServer({
    ...proxyConfig.additionalProxyServerOptions,
    ...tlsOptions,
    handshakeTimeout: socketTimeout(proxyConfig.headerTimeoutMs, DEFAULT_HEADER_TIMEOUT_MS),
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

    Global Whitelist: ${globalWhitelist?.size ?? 'Not Configured'} entries
    Global Blacklist: ${globalBlacklist?.size ?? 'Not Configured'} entries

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
        Hostnames:  ${Array.isArray(service.proxyHostnames) ? service.proxyHostnames.join(", ") : ""}
        Target:     ${service.serverHostname}:${service.serverPort}
        TLS:        ${service.useTls ? "Enabled (https)" : "Disabled"}
        Auth:       ${service.auth ? `Protected (${service.authType})` : "PUBLIC"}
        Credential: ${credentialType}
    `));
  });
  console.log('='.repeat(80));
}


function connectionHandler(proxyConnection) {
  const ip = normalizeIp(proxyConnection.remoteAddress);

  if (!ip) {
    LOG.CONNECTION_ERROR && console.error(timestamp(), `[CONNECTION_ERROR] No IP?!`, proxyConnection.remoteAddress);
    return proxyConnection.destroy(); // Why does this happen sometimes?
  }

  // Global Blacklist
  if (globalBlacklist?.matches(ip)) {
    LOG.CONNECTION_REFUSED && console.log(timestamp(), `🖥 ${ip}`, `[CONNECTION_BLOCKED_BLACKLISTED] Blacklisted attempted to connect!`);
    return proxyConnection.destroy();
  }
  // Global Whitelist
  if (globalWhitelist && !globalWhitelist.matches(ip)) {
    LOG.CONNECTION_REFUSED && console.log(timestamp(), `🖥 ${ip}`, `[CONNECTION_BLOCKED_UNWHITELISTED] Unwhitelisted attempted to connect!`);
    return proxyConnection.destroy();
  }

  let connectionToService;
  let headerBuffer = Buffer.alloc(0);
  let headerParsed = false;
  let remainingBodyBytes = 0;
  let pendingAuthPost = null;
  let webSocketEstablished = false;
  let upgradeDeadline;

  let bodyDeadline;
  const headerTimeoutMs = socketTimeout(proxyConfig.headerTimeoutMs, DEFAULT_HEADER_TIMEOUT_MS);
  const idleTimeoutMs = socketTimeout(proxyConfig.socketIdleTimeoutMs, DEFAULT_SOCKET_IDLE_TIMEOUT_MS);
  const headerDeadline = setTimeout(() => {
    LOG.CONNECTION_REFUSED && console.log(timestamp(), `🖥 ${ip}`, `[CONNECTION_TIMEOUT] Connection timed out.`);
    destroyBothConnections();
  }, headerTimeoutMs);
  proxyConnection.setTimeout(idleTimeoutMs, destroyBothConnections);

  proxyConnection.on("data", data => {
    if (webSocketEstablished) return writeServerConnection(data);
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
      if (remainingBodyBytes === 0) clearTimeout(bodyDeadline);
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
      if (transferEncoding !== undefined) {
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
      const connectionTokens = getConnectionTokens(headers);
      const webSocketRequested = getHeader(headers, "Upgrade")?.toLowerCase() === "websocket";
      const webSocketKey = getHeader(headers, "Sec-WebSocket-Key") || "";
      if (webSocketRequested && (method !== "GET" || httpVer !== "HTTP/1.1" || contentLength !== 0 ||
          !connectionTokens.includes("upgrade") || connectionTokens.some(name => WEBSOCKET_REQUEST_HEADERS.has(name)) ||
          getHeader(headers, "Sec-WebSocket-Version") !== "13" ||
          !/^[A-Za-z0-9+/]{22}==$/.test(webSocketKey) || Buffer.from(webSocketKey, "base64").toString("base64") !== webSocketKey)) {
        return proxyConnection.end(`${httpVer} 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n`);
      }
      if (rawDataBuffer.length > contentLength) {
        LOG.CONNECTION_REFUSED && console.log(timestamp(), `🖥 ${ip}`, `[CONNECTION_REFUSED_PIPELINED_REQUEST] Multiple requests in a single client packet are not allowed.`);
        return destroyBothConnections();
      }
      remainingBodyBytes = contentLength - rawDataBuffer.length;
      headerParsed = true;
      clearTimeout(headerDeadline);
      if (remainingBodyBytes > 0) {
        bodyDeadline = setTimeout(destroyBothConnections, socketTimeout(
          proxyConfig.requestBodyTimeoutMs, DEFAULT_REQUEST_BODY_TIMEOUT_MS));
      }

      let ipFormatted = `🖥 ${ip}`;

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
      const ipHeader = typeof serviceOptions.realIpHeader === "string" ? serviceOptions.realIpHeader : "";
      const trustedPeer = isTrustedProxy(ip);
      const realIp = trustedPeer && ipHeader && !FRAMING_HEADERS.has(ipHeader.toLowerCase()) && !connectionTokens.includes(ipHeader.toLowerCase())
        ? normalizeIp(getHeader(headers, ipHeader))
        : null;
      ipFormatted = realIp ? `🏛️ ${ip} 🖥 ${realIp}` : `🖥 ${ip}`;

      // Make sure using supported version
      if (serviceOptions.supportedVersions && (!Array.isArray(serviceOptions.supportedVersions) || !serviceOptions.supportedVersions.includes(httpVer))) {
        LOG.CONNECTION_REFUSED && console.log(timestamp(), ipFormatted, '→', hostname, `[CONNECTION_UNSUPPORTED_VERSION] using unsupported version ${httpVer}`);
        return proxyConnection.destroy();
      }

      // Check whitelist/blacklist again with custom options
      // Whitelist
      const whitelistPath = service.whitelist || serviceDefaults?.whitelist;
      if (whitelistPath) {
        const whitelist = serviceIpLists.get(whitelistPath);
        if (!whitelist) return proxyConnection.destroy();
        if (!whitelist.matches(ip)) {
          LOG.CONNECTION_REFUSED && console.log(timestamp(), ipFormatted, '→', hostname, `[CONNECTION_REFUSED_UNWHITELISTED] Unwhitelisted attempted to connect!`);
          return proxyConnection.destroy();
        }
      }
      // Blacklist
      const blacklistPath = service.blacklist || serviceDefaults?.blacklist;
      if (blacklistPath) {
        const blacklist = serviceIpLists.get(blacklistPath);
        if (!blacklist) return proxyConnection.destroy();
        if (blacklist.matches(ip) || (realIp && blacklist.matches(realIp))) {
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

        const rateLimitKey = JSON.stringify([serviceIds.get(service), realIp || ip]);
        const authTypes = (Array.isArray(serviceOptions.authType) ? serviceOptions.authType : [serviceOptions.authType])
          .map(type => String(type).toLowerCase());
        const cookieAuth = authTypes.some(type => type === "form" || type === "cookies");
        if (cookieAuth && (typeof serviceOptions.authCookie !== "string" || !HEADER_NAME.test(serviceOptions.authCookie))) {
          return destroyBothConnections();
        }
        function sendLockout(ms) {
          proxyConnection.end(
            `${httpVer} 429 Too Many Requests\r\n` +
            `Retry-After: ${Math.max(1, Math.ceil(ms / 1000))}\r\n` +
            `Connection: close\r\nContent-Length: 0\r\n\r\n`
          );
        }
        if (cookieAuth && method === "POST" && uri.split("?", 1)[0] === "/__reproxy/login") {
          const lockoutMs = getAuthLockoutRemainingMs(rateLimitKey);
          if (lockoutMs > 0) return sendLockout(lockoutMs);
          if (contentLength > MAX_AUTH_BODY_BYTES) {
            LOG.CONNECTION_REFUSED && console.log(timestamp(), ipFormatted, '→', hostname, `[AUTH_REFUSED_BODY_TOO_LARGE] Auth form body exceeded ${MAX_AUTH_BODY_BYTES} bytes.`);
            return proxyConnection.end(
              `${httpVer} 413 Payload Too Large\r\n` +
              `Connection: close\r\n` +
              `Content-Length: 0\r\n\r\n`
            );
          }

          const finishFormAuth = (bodyBuffer) => {
            const lockoutMs = getAuthLockoutRemainingMs(rateLimitKey);
            if (lockoutMs > 0) return sendLockout(lockoutMs);
            const form = new URLSearchParams(bodyBuffer.toString("utf8"));
            const username = form.get(`proxy_username_${hostname}`) || "";
            const password = form.get(`proxy_password_${hostname}`) || "";
            const credential = username ? `${username}:${password}` : password;
            if (testCredentials(serviceOptions, credential)) {
              clearAuthFailures(rateLimitKey);
              const configuredMaxAge = Number(serviceOptions.cookieMaxAge);
              const maxAge = Number.isInteger(configuredMaxAge) && configuredMaxAge > 0 && configuredMaxAge <= 2 ** 31 - 1
                ? configuredMaxAge
                : 86400;
              if (authSessions.size >= 1000) pruneExpiredSessions();
              const token = crypto.randomBytes(32).toString("base64url");
              authSessions.set(token, {
                service,
                hostname: hostname.toLowerCase(),
                passwordConfig: JSON.stringify(serviceOptions.authPassword),
                expiresAt: Date.now() + (maxAge * 1000),
              });
              const secure = proxyConnection.encrypted || serviceOptions.secureCookies === true ? "; Secure" : "";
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
            if (remainingLockout > 0) return sendLockout(remainingLockout);
            sendFormLoginPage();
          };

          if (remainingBodyBytes > 0) {
            pendingAuthPost = { chunks: [rawDataBuffer], finish: finishFormAuth };
            return;
          }
          return finishFormAuth(rawDataBuffer);
        }

        // Check authorization
        const lockoutMs = getAuthLockoutRemainingMs(rateLimitKey);
        let authorized = lockoutMs > 0 && cookieAuth && checkAuthorization("cookies", false);
        if (!authorized && lockoutMs > 0) return sendLockout(lockoutMs);
        for (let i = 0; !authorized && i < authTypes.length; i++) {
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
          } else if (session && session.service === service && session.hostname === hostname.toLowerCase() && session.passwordConfig === JSON.stringify(serviceOptions.authPassword)) {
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
          const [, token = ""] = /^Basic +([A-Za-z0-9+/]+={0,2})$/i.exec(authHeader) || [];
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
          const header = typeof serviceOptions.customAuthHeader === "string" ? getHeader(headers, serviceOptions.customAuthHeader) : undefined;
          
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
        if (!password) return false;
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

      stripHopByHopHeaders(headers, connectionTokens);
      for (const name of FORWARDING_HEADERS) setHeader(headers, name);
      if (ipHeader && !FRAMING_HEADERS.has(ipHeader.toLowerCase())) setHeader(headers, ipHeader);
      if (!trustedPeer || realIp) setHeader(headers, "X-Forwarded-For", realIp || ip);
      for (const [header, value] of Object.entries(serviceOptions.modifiedHeaders || {})) {
        const name = header.toLowerCase();
        if (!HEADER_NAME.test(header)) return destroyBothConnections();
        if ((FRAMING_HEADERS.has(name) && name !== "host") ||
            (webSocketRequested && WEBSOCKET_REQUEST_HEADERS.has(name)) || value === true) continue;
        if (!value) {
          setHeader(headers, header);
          continue;
        }
        if (typeof value !== "string") return destroyBothConnections();
        const rewritten = formatString(value, {
          proxyHostname: hostname,
          serverHostname: serviceOptions.serverHostname,
          serverPort: serviceOptions.serverPort,
          hostname,
          serverOptions: serviceOptions,
          headers,
          ip
        });
        if (INVALID_HEADER_VALUE.test(rewritten)) return destroyBothConnections();
        setHeader(headers, header, rewritten);
      }
      if (!hostnameRegex.test(getHeader(headers, "Host") || "")) return destroyBothConnections();
      setHeader(headers, "Content-Length", webSocketRequested ? undefined : contentLengthHeader);
      setHeader(headers, "Connection", webSocketRequested ? "Upgrade" : "close");
      if (webSocketRequested) {
        if (getHeader(headers, "Sec-WebSocket-Key") !== webSocketKey ||
            getHeader(headers, "Sec-WebSocket-Version") !== "13") return destroyBothConnections();
        setHeader(headers, "Upgrade", "websocket");
      }

      // Is bypassed URI
      const bypassOptions = serviceOptions.uriBypass?.[uri];
      if (bypassOptions) {
        const data = bypassOptions.data ?? "";
        const status = bypassOptions.statusCode ?? 200;
        const message = bypassOptions.statusMessage ?? "";
        const responseHeaders = Object.create(null);
        if (typeof data !== "string" || !Number.isInteger(status) || status < 200 || status > 599 ||
            typeof message !== "string" || INVALID_HEADER_VALUE.test(message)) return destroyBothConnections();
        for (const [name, value] of Object.entries(bypassOptions.headers || {})) {
          if (FRAMING_HEADERS.has(name.toLowerCase())) continue;
          if (!HEADER_NAME.test(name) || typeof value !== "string" || INVALID_HEADER_VALUE.test(value)) return destroyBothConnections();
          setHeader(responseHeaders, name, value);
        }
        const statusAllowsBody = status !== 204 && status !== 205 && status !== 304;
        if (statusAllowsBody) setHeader(responseHeaders, "Content-Length", Buffer.byteLength(data));
        if (status === 205) setHeader(responseHeaders, "Content-Length", "0");
        setHeader(responseHeaders, "Connection", "close");
        const responseLines = Object.entries(responseHeaders).map(([name, value]) => `${name}: ${value}`).join("\r\n");
        const prefix = Buffer.from(`${httpVer} ${status} ${message}\r\n${responseLines}\r\n\r\n`, "latin1");
        return proxyConnection.end(statusAllowsBody && method !== "HEAD" ? Buffer.concat([prefix, Buffer.from(data)]) : prefix);
      }

      // Reconstruct data
      const outgoingLine = `${method} ${serviceOptions.forceUri || uri} ${httpVer}`;
      if (!requestLineRegex.test(outgoingLine) || /[\r\n]/.test(outgoingLine)) return destroyBothConnections();
      const reconstructedData = Buffer.concat([
        Buffer.from(outgoingLine, "latin1"), // Request line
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

        try {
          connectionToService = (serviceOptions.useTls ? tls : net).connect({
            ...serviceOptions.additionalServerOptions,
            host: serviceOptions.serverHostname,
            port: serviceOptions.serverPort,
            rejectUnauthorized: serviceOptions.rejectUnauthorized !== false,
          });
        } catch (err) {
          LOG.CONNECTION_ERROR && console.error(timestamp(), "[SERVICE_CONNECTION_ERROR]", err.message);
          return destroyBothConnections();
        }

        // Server events
        connectionToService.setTimeout(idleTimeoutMs, () => {
          LOG.CONNECTION_ERROR && console.error(timestamp(), "[SERVICE_CONNECTION_TIMEOUT] Upstream connection timed out.");
          destroyBothConnections();
        });
        if (webSocketRequested) {
          const expectedAccept = crypto.createHash("sha1").update(webSocketKey + WEBSOCKET_GUID).digest("base64");
          upgradeDeadline = setTimeout(destroyBothConnections, headerTimeoutMs);
          let responseBuffer = Buffer.alloc(0);
          function onUpgradeResponse(data) {
            responseBuffer = Buffer.concat([responseBuffer, data]);
            while (responseBuffer.length > 0) {
              const end = responseBuffer.indexOf(HEADER_SEPARATOR);
              if (end < 0) {
                if (responseBuffer.length > MAX_REQUEST_HEADER_BYTES + HEADER_SEPARATOR.length - 1) destroyBothConnections();
                return;
              }
              if (end > MAX_REQUEST_HEADER_BYTES) return destroyBothConnections();
              const [statusLine, ...lines] = responseBuffer.subarray(0, end).toString("latin1").split("\r\n");
              const status = /^(HTTP\/1\.[01]) ([1-5][0-9]{2})(?: [\t\x20-\x7e\x80-\xff]*)?$/.exec(statusLine);
              if (!status || /[\r\n]/.test(statusLine)) return destroyBothConnections();
              if (status[2] !== "101" && status[2].startsWith("1")) {
                const next = end + HEADER_SEPARATOR.length;
                writeProxyConnection(responseBuffer.subarray(0, next));
                responseBuffer = responseBuffer.subarray(next);
                continue;
              }
              if (status[2] === "101") {
                if (status[1] !== "HTTP/1.1" || !isWebSocketResponse(lines, expectedAccept)) return destroyBothConnections();
                webSocketEstablished = true;
              }
              clearTimeout(upgradeDeadline);
              connectionToService.off("data", onUpgradeResponse);
              connectionToService.on("data", writeProxyConnection);
              writeProxyConnection(responseBuffer);
              return;
            }
          }
          connectionToService.on("data", onUpgradeResponse);
        } else {
          connectionToService.on("data", writeProxyConnection);
        }
        connectionToService.on("close", () => closeProxyConnection(remainingBodyBytes > 0));
        connectionToService.on("end", () => closeProxyConnection(remainingBodyBytes > 0));
        connectionToService.on("error", err => {
          LOG.CONNECTION_ERROR && console.error(timestamp(), "[SERVICE_CONNECTION_ERROR]", err);
          destroyBothConnections();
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
  proxyConnection.on("close", () => {
    clearTimeout(headerDeadline);
    clearTimeout(bodyDeadline);
    clearTimeout(upgradeDeadline);
    closeServerConnection(true);
  });
  proxyConnection.on("end", () => {
    if (pendingAuthPost) return destroyBothConnections();
    closeServerConnection();
  });
  proxyConnection.on("error", err => {
    LOG.PROXY_ERROR && console.error(timestamp(), `🖥 ${ip}`, "[PROXY_SERVER_ERROR]", err);
    closeServerConnection();
  });
  proxyConnection.on("drain", () => connectionToService?.resume());

  function destroyBothConnections() {
    closeServerConnection(true);
    closeProxyConnection(true);
  }
  function closeServerConnection(force = false) { if (connectionToService && !connectionToService.destroyed && (force || !connectionToService.writableEnded)) force ? connectionToService.destroy() : connectionToService.end() }
  function closeProxyConnection(force = false) { if (proxyConnection && !proxyConnection.destroyed && (force || !proxyConnection.writableEnded)) force ? proxyConnection.destroy() : proxyConnection.end() }
  function writeServerConnection(data) { if (connectionToService && !connectionToService.destroyed && !connectionToService.writableEnded) if (!connectionToService.write(data)) proxyConnection.pause() }
  function writeProxyConnection(data) { if (proxyConnection && !proxyConnection.destroyed && !proxyConnection.writableEnded) if (!proxyConnection.write(data)) connectionToService.pause() }
}

function shutdownProxy() {
  LOG.PROXY_INFO && console.log(timestamp(), "[PROXY_SHUTDOWN] Shutting down proxy...");
  proxyServer?.close();
  adminServerInstance?.close();
  services.unwatch?.();
  for (const close of serviceIpListWatchers.values()) close();
  fw.unwatchAll();
  LOG.PROXY_INFO && console.log(timestamp(), "[PROXY_SHUTDOWN] Stopped.");
  process.exit(0);
}

main();
