const fs = require("fs");
const path = require("path");
const { BlockList, isIP, SocketAddress } = require("net");

// Strict RFC 9110 header name token and value (no control chars, no CR/LF, no whitespace before ':')
const headersRegex = /^([!#$%&'*+\-.^_`|~0-9A-Za-z]+):[ \t]*([^\x00-\x08\x0a-\x1f\x7f]*)$/; // Host: localhost

// Strict HTTP/1.x request line: uppercase method token, origin-form URI without control chars/whitespace, HTTP/1.0 or HTTP/1.1
const requestLineRegex = /^([A-Z]{1,16}) (\/[^\s\x00-\x1f\x7f]*) (HTTP\/1\.[01])$/; // GET /hello/world HTTP/1.1
const hostnameRegex = /^([a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*|\[[0-9a-fA-F:]+\])(?::\d+)?$/; // localhost or [::1] (excludes port)

function splitOnce(input, delimiter) {
  const idx = input.indexOf(delimiter);
  if (idx !== -1) {
    const before = input.slice(0, idx);
    const after = input.slice(idx + delimiter.length);
    return [before, after];
  }
  return [input, ''];
}

/**
 * Get JSON from file path
 * @param {string} filePath File path
 * @returns {object} JSON
 */
function readJson(filePath) {
  return JSON.parse(fs.readFileSync(filePath, "utf-8"));
}

/**
 * Parses a text file and returns an array of non-empty, non-comment lines.
 * Lines starting with `//` or `#`, or lines that are empty, are ignored.
 * @param {string} fileContent - The content of the text file as a string.
 * @returns {string[]} An array of strings containing the valid lines from the file.
 */
function parseTxtFile(fileContent) {
  const lines = fileContent.split('\n');
  const parsedLines = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    // Skip empty lines or comments
    if (line && !(line.startsWith('//') || line.startsWith('#'))) {
      parsedLines.push(line);
    }
  }
  return parsedLines;
}

function parseIpRule(rule) {
  if (typeof rule !== "string") return null;
  const parts = rule.split("/");
  const [address, prefix] = parts;
  const version = isIP(address);
  if (!version || address.includes("%") || parts.length > 2) return null;
  if (prefix !== undefined && (!/^(0|[1-9][0-9]*)$/.test(prefix) || Number(prefix) > (version === 4 ? 32 : 128))) return null;
  return { address, prefix, family: version === 4 ? "ipv4" : "ipv6" };
}

function validateIpList(rules) {
  if (!Array.isArray(rules) || rules.some(rule => !parseIpRule(rule))) {
    throw new Error("IP list must contain only valid addresses or CIDR ranges");
  }
  return rules;
}

function normalizeIp(address) {
  if (typeof address !== "string" || address.includes("%")) return null;
  const version = isIP(address);
  if (version === 4) return address;
  if (version !== 6) return null;
  // SocketAddress canonicalizes IPv6, including IPv4-mapped addresses.
  const normalized = new SocketAddress({ address, family: "ipv6" }).address;
  return normalized.startsWith("::ffff:") ? normalized.slice(7) : normalized;
}

function addIpRule(list, rule) {
  const { address, prefix, family } = rule;
  if (prefix === undefined) list.addAddress(address, family);
  else list.addSubnet(address, Number(prefix), family);
}

function createIpMatcher(rules) {
  const list = new BlockList();
  for (const rule of validateIpList(rules)) addIpRule(list, parseIpRule(rule));
  return ip => list.check(ip, isIP(ip) === 4 ? "ipv4" : "ipv6");
}

function ipMatch(ip, matches) {
  const version = isIP(ip);
  if (!version) return false;
  const family = version === 4 ? "ipv4" : "ipv6";
  for (const rule of matches) {
    const parsed = parseIpRule(rule);
    if (!parsed) continue;
    const list = new BlockList();
    addIpRule(list, parsed);
    if (list.check(ip, family)) return rule;
  }
  return false;
}

/**
 * Parses array of string headers
 * @param {object} splitHeaders Array of headers as string (Host: localhost)
 * @returns {object} Parsed headers
 */
function getHeaders(splitHeaders) {
  const headers = {};
  const names = new Set();
  for (let i = 0; i < splitHeaders.length; i++) {
    const header = splitHeaders[i];
    if (!header || /[\r\n\x00]/.test(header)) return null;
    const m = header.match(headersRegex);
    if (!m) return null;
    const name = m[1].toLowerCase();
    if (names.has(name)) return null;
    names.add(name);
    headers[m[1]] = m[2].replace(/[ \t]+$/, "");
  }
  return headers;
}

/**
 * Find server object using hostname and wildcard support.
 * Supports proxyHostnames with wildcards:
 *    - A pattern like "foo.*.example.com" will match "foo.bar.example.com".
 *    - A pattern like "**.example.com" will match "foo.example.com" or "foo.bar.baz.example.com".
 * @param {Map} services A Map of services with keys as identifiers and values as server objects
 * @param {string} hostname Hostname to search for
 * @returns {object|null} - Returns the matching service or null if no match is found.
 */
function findService(services, hostname) {
  if (hostname.length > 253) return null;
  const exact = new Set();
  const wildcards = new Set();
  const host = hostname.toLowerCase();
  for (const service of services.values()) {
    if (!Array.isArray(service?.proxyHostnames)) continue;
    for (const pattern of service.proxyHostnames) {
      if (typeof pattern !== "string" || !pattern || pattern.length > 253) continue;
      if (!pattern.includes("*")) {
        if (pattern.toLowerCase() === host) exact.add(service);
        continue;
      }
      if (matchHostnamePattern(pattern.toLowerCase(), host)) wildcards.add(service);
    }
  }
  const matches = exact.size ? exact : wildcards;
  return matches.size === 1 ? matches.values().next().value : null;
}

function matchHostnamePattern(pattern, hostname) {
  // Track which hostname prefixes match the pattern so far, without regex backtracking.
  let previous = new Uint8Array(hostname.length + 1);
  let next = new Uint8Array(previous.length);
  previous[0] = 1;
  for (const token of pattern.match(/\*\*|./gs)) {
    next[0] = token === "**" ? previous[0] : 0;
    for (let i = 1; i <= hostname.length; i++) {
      if (token === "**") next[i] = previous[i] || next[i - 1];
      else if (token === "*") next[i] = hostname[i - 1] !== "." && (previous[i - 1] || next[i - 1]);
      else next[i] = previous[i - 1] && token === hostname[i - 1];
    }
    [previous, next] = [next, previous];
  }
  return previous[hostname.length] === 1;
}

/**
 * Formats strings with `%{}` syntax and dot notation (eg. `%{hello.world}` with options `{ hello: { world: "Hello, World!" } }`)
 * @param {string} string String to format
 * @param {object} options Object to use for formatting
 * @param {any} undef Value to use with undefined values
 * @returns {string} Formatted string
 */
function formatString(string, options, undef = "") {
  let formatted = string;
  formatted = formatted.replace(/%{(.*?)}/g, (_, match) => {
    let curr = options;
    for (const part of match.split(".")) {
      if (curr === null || curr === undefined || typeof curr !== "object" || !Object.hasOwn(curr, part)) {
        return undef;
      }
      curr = curr[part];
    }
    return curr ?? undef;
  });
  return formatted;
}

/**
 * Parse string of cookies into object
 * @param {string} cookiesString String of cookies
 * @returns {object} Parsed cookies
 */
function parseCookies(cookiesString) {
  const cookies = {};
  const parts = cookiesString.split(/;\s*/);
  for (let i = 0; i < parts.length; i++) {
    const part = parts[i].trim();
    const [name, value] = splitOnce(part, "=");
    if (name) cookies[name] = value;
  }
  return cookies;
}


/**
 * Stringifies object of cookies
 * @param {object} cookies Object of cookies
 * @returns {string} Stringified cookies
 */
function stringifyCookies(cookies) {
  return Object.entries(cookies).map(([k,v]) => `${k}=${v}`).join("; ");
}

/**
 * Merges objects
 * @param {object} obj Object
 * @param {object} def Object of defaults
 * @returns {object} Merged objects
 */
function objectDefaults(obj, def) {
  const isRecord = value => value !== null && typeof value === "object" && !Array.isArray(value);
  if (!isRecord(obj)) return isRecord(def) ? { ...def } : def;
  const result = { ...obj };
  if (!isRecord(def)) return result;
  Object.entries(def).forEach(([key, value]) => {
    if (result[key] === undefined) result[key] = value;
    else if (isRecord(value) && isRecord(result[key])) result[key] = objectDefaults(result[key], value);
  });
  return result;
}

class FileWatcher {
  constructor() {
    this.watchers = new Map();
  }
  /**
   * Watches for file changes
   * @param {string} filepath File path to watch
   * @param {function} onChange Callback for when file is changed
   */
  watch(filepath, onChange, { immediate = true, interval = 5007, parseJson = filepath.endsWith(".json"), onError } = {}) {
    const handler = () => {
      try {
        let data = fs.readFileSync(filepath, "utf-8");
        if (parseJson) data = JSON.parse(data);
        onChange(data, filepath);
      } catch (err) {
        if (onError) onError(err);
        else console.error(`Failed to read '${filepath}', error:`, err);
      }
    };

    if (!this.watchers.has(filepath)) {
      this.watchers.set(filepath, []);
    }
    fs.watchFile(filepath, { interval }, handler);
    this.watchers.get(filepath).push(handler);
    if (immediate) handler();
  }
  /** Stops watching a specific file */
  unwatch(filepath) {
    if (this.watchers.has(filepath)) {
      const listeners = this.watchers.get(filepath);
      listeners.forEach(listener => fs.unwatchFile(filepath, listener));
      this.watchers.delete(filepath);
    }
  }
  /** Stops watching all files */
  unwatchAll() {
    for (const [filepath, listeners] of this.watchers.entries()) {
      listeners.forEach(listener => fs.unwatchFile(filepath, listener));
    }
    this.watchers.clear();
  }
}


/**
 * Dynamically creates a live-reloaded file map for a specified directory.
 * This map automatically includes all files in the specified folder, parsing JSON files into objects.
 * The map updates automatically when files are added, removed, or modified.
 * The file name (without extension) is used as the key in the map.
 * 
 * @param {string} globPattern - The file path pattern used to determine the directory and file extension.
 * @param {(content: any, key: string, filename: string) => any} [onRead] - An optional callback function to process file content before storing it in the map.
 * @returns {Map<string, any> & { init: Function, watch: Function, unwatch: Function }} - A Map object containing file contents with additional methods to initialize, watch, and unwatch file changes.
 */
function createLiveFileMap(globPattern, onRead) {
  const watchDirectory = path.dirname(globPattern);
  const fileExtension = path.extname(globPattern).slice(1);

  const map = new Map();
  map.init = init;
  map.watch = watch;
  map.unwatch = unwatch;

  function init() {
    const files = fs.readdirSync(watchDirectory);
    for (const filename of files) {
      if (filename.endsWith(`.${fileExtension}`) && !filename.startsWith('_')) {
        const fullPath = path.join(watchDirectory, filename);
        const key = path.basename(filename, `.${fileExtension}`);
        try {
          let fileContent = JSON.parse(fs.readFileSync(fullPath, 'utf-8'));
          if (onRead) fileContent = onRead(fileContent, key, filename);
          map.set(key, fileContent);
        } catch (err) {
          console.error(`Error reading JSON from ${fullPath}:`, err);
        }
      }
    }
  }

  function watch() {
    map.watcher = fs.watch(watchDirectory, (eventType, filename) => {
      if (!filename) return;
      const fullPath = path.join(watchDirectory, filename);
      if (eventType === 'rename') {
        if (fs.existsSync(fullPath)) {
          if (filename.endsWith(`.${fileExtension}`) && !filename.startsWith('_')) {
            // console.log(`File added or updated: ${filename}`);
            const key = path.basename(filename, `.${fileExtension}`);
            try {
              let fileContent = JSON.parse(fs.readFileSync(fullPath, 'utf-8'));
              if (onRead) fileContent = onRead(fileContent, key, filename);
              map.set(key, fileContent);
            } catch (err) {
              console.error(`Error reading JSON from ${fullPath}:`, err);
            }
          }
        } else {
          // console.log(`File removed: ${filename}`);
          if (filename.endsWith(`.${fileExtension}`) && !filename.startsWith('_')) {
            const key = path.basename(filename, `.${fileExtension}`);
            map.delete(key);
          }
        }
      } else if (eventType === 'change') {
        if (filename.endsWith(`.${fileExtension}`) && !filename.startsWith('_')) {
          // console.log(`File changed: ${filename}`);
          const key = path.basename(filename, `.${fileExtension}`);
          try {
            let fileContent = JSON.parse(fs.readFileSync(fullPath, 'utf-8'));
            if (onRead) fileContent = onRead(fileContent, key, filename);
            map.set(key, fileContent);
          } catch (err) {
            console.error(`Error reading JSON from ${fullPath}:`, err);
          }
        }
      }
    });
    // console.log('Watcher started.', watchDirectory);
  }

  function unwatch() {
    if (map.watcher) {
      map.watcher.close();
      // console.log('Watcher stopped.');
    }
  }

  init();
  return map;
}


/**
 * Finds specific header case-insensitive
 * @param {object} headers Headers
 * @param {string} name Header to look for
 * @returns {string} Header value
 */
function getHeader(headers, name) {
  const lowerName = name.toLowerCase();
  for (const key in headers) {
    if (Object.hasOwn(headers, key) && key.toLowerCase() === lowerName) {
      return headers[key];
    }
  }
  return undefined;
}

/**
 * Sets or deletes header case-insensitive
 * @param {object} headers Headers
 * @param {string} name Header to change
 * @param {string} value New header value
 */
function setHeader(headers, name, value) {
  const key = Object.keys(headers).find(i => i.toLowerCase() === name.toLowerCase());
  if (value !== undefined && value !== null && value !== "") {
    const sanitized = String(value).replace(/[\r\n\x00]/g, "");
    if (sanitized) headers[key || name] = sanitized;
    else delete headers[key || name];
  } else {
    delete headers[key || name];
  }
}

/**
 * Timestamp for logs
 * @returns {string} Timestamp
 */
function timestamp() {
  const date = new Date();
  return `[${date.toLocaleString()}]\t`;
}

/**
 * Returns the options object deeply merged with the defaults.
 * Extranous properties are not included in the returned object.
 * @param {object} defaults - The object that contains the default values.
 * @param {object|undefined|null} [options] - The object to be merged into defaultObj. (it does not mutate this argument)
 * @returns {object} the merged object.
 *
 * @example
 * function myFunction(options) {
 *   options = defaults({
 *     foo: true,
 *     bar: {
 *       a: 1,
 *       b: 2,
 *     },
 *   }, options);
 *
 *   // do stuff with options
 * }
 */
function defaults(defaults, options) {
  function isObj(x) { return x !== null && typeof x === 'object'; }
  function hasOwn(obj, prop) { return Object.prototype.hasOwnProperty.call(obj, prop); }

  if (isObj(options)) for (let prop in defaults) {
    if (hasOwn(defaults, prop) && hasOwn(options, prop) && options[prop] !== undefined) {
      if (isObj(defaults[prop])) defaults(defaults[prop], options[prop]);
      else defaults[prop] = options[prop];
    }
  }
  return defaults;
}

/**
 * LogFlag
 * A lightweight logging utility that supports dynamic log level management using bitmasks.
 * @param {string[]} [levels=['ERROR', 'WARN', 'DEBUG', 'INFO', 'VERBOSE']] - The log levels available to use.
 * @return {Object} - The logger level object with flags used for managing log levels.
 * @example
 * const LOG = LogFlag();
 * LOG.setLevel(LOG.levels.VERBOSE);
 * 
 * LOG.INFO && console.log('Hello world');
 * LOG.WARN && console.warn('Warning message');
 */
function LogFlag(levels = ['ERROR', 'WARN', 'INFO', 'DEBUG', 'VERBOSE']) {
  const LOG = Object.create({
    /**
     * Defines the log available to use.
     * @param {string[]} levelNames - Array of log level names.
     */
    defineLevels(levelNames) {
      this.levels = {};
      let bitmask = 0x1;
      for (const name of levelNames) {
        this.levels[name] = bitmask;
        Object.defineProperty(this, name, {
          value: false,
          writable: true,
          enumerable: true,
        });
        bitmask <<= 1;
      }
      this.levels.NONE = 0;
      this.levels.ALL = (bitmask - 1);
      this.enableLevels(levelNames.filter(name => !name.endsWith("DEBUG"))
        .reduce((mask, name) => mask | this.levels[name], 0));
      return this.levels;
    },
    /**
     * Enables all log levels up to and including the specified level.
     * @param {number} level - The bitmask of the log level up to which levels are enabled.
     * @example LOG.enableLevels(LOG.levels.INFO)
     */
    setLevel(level) {
      if (typeof level !== 'number') throw new Error(`Invalid argument (${level})! It should be a reference (e.g.: LOG.levels.ERROR) or a number.`);
      return this.enableLevels(level - 1 | level);
    },
    /**
     * Enables specific log levels based on the provided bitmask.
     * @param {number} levelsBitmask - Bitmask representing the log levels to enable.
     * @example LOG.enableLevels(LOG.levels.ERROR | LOG.levels.WARN | LOG.levels.VERBOSE)
     */
    enableLevels(levelsBitmask) {
      if (typeof levelsBitmask !== 'number') throw new Error(`Argument is not a bitmask! (${levelsBitmask}) It should be a number or a bitwise expression.`);
      Object.keys(this).forEach(LEVEL => {
        this[LEVEL] = Boolean(levelsBitmask & this.levels[LEVEL]);
      });
      return this.currentLevel = levelsBitmask;
    },
    /** Enables or disable a specific log levels by its name. */
    toggleLevel(levelName, enable) {
      if (this.levels[levelName] === undefined) throw new Error(`Invalid levelName! (${levelName})`);
      if (![true, false, 0, 1].includes(enable)) throw new Error(`Invalid value! ${levelName}: ${enable} is not true/false or 0/1!`);
      this.enableLevels(enable ? (this.currentLevel | this.levels[levelName]) : (this.currentLevel & ~this.levels[levelName]));
    },
    /**
     * Logs a message if the specified log level is enabled.
     * @param {number} level - The bitmask of the log level.
     * @param {string} message - The message to log.
     */
    log(level, ...args) {
      (this.currentLevel & level) && console.log(...args);
    },
  },
    {
      levels: { value: {}, writable: true, enumerable: false },
      currentLevel: { value: 0x0, writable: true, enumerable: false },
    });

  LOG.defineLevels(levels);
  return LOG;
}

function copyRecursiveSync(src, dest) {
  const stats = fs.statSync(src);
  if (stats.isDirectory()) {
    if (!fs.existsSync(dest)) {
      fs.mkdirSync(dest);
    }
    fs.readdirSync(src).forEach(childItem => {
      copyRecursiveSync(path.join(src, childItem), path.join(dest, childItem));
    });
  } else {
    fs.copyFileSync(src, dest);
  }
}

/**
 * Removes the indentation of multiline strings
 * @param  {string} str A template literal string
 * @return {string} A string without the indentation
 */
function dedent(str) {
  str = str.replace(/^[ \t]*\r?\n/, ''); // remove leading blank line
  var indent = /^[ \t]+/m.exec(str); // detected indent
  if (indent) str = str.replace(new RegExp('^' + indent[0], 'gm'), ''); // remove indent
  return str.replace(/(\r?\n)[ \t]+$/, '$1'); // remove trailling blank line
};

module.exports = {
  requestLineRegex,
  hostnameRegex,
  LogFlag,
  readJson,
  parseTxtFile,
  ipMatch,
  validateIpList,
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
  splitOnce,
};
