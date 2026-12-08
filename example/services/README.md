Services
=========

Create a JSON file in the `/services` folder for each service you want to expose.

Any service file can be added, removed, or modified at any time. Changes take effect live for new incoming connections. (existing connections are not terminated, they might still be using old settings).

A service looks something like this:

### Example:
chat.json
```json
{
    "enabled": false,
    "proxyHostnames": ["chat.example.com", "chat.example.net"],
    "serverHostname": "10.0.0.11",
    "serverPort": 3000,
    "useTls": false,
    "auth": true,
    "authType": "cookies",
    "authPassword": ""
}
```

Files prefixed with `_` are ignored. (except `_defaults.json` read below).
You can use this to disable a service or to have drafts.

## Properties
```jsonc
{
    "proxyHostnames": ["chat.example.com", "chat.example.net"],        // Requests matching these hostnames will get routed to this service
    "serverHostname": "10.0.0.11",                                     // The hostname to connect to
    "serverPort": 443,                                                 // The port to connect to
    "useTls": true,                                                    // Connect using TLS (HTTPS)
    "rejectUnauthorized": true,                                        // Verify upstream TLS certificates. Set to false only when you intentionally accept self-signed/internal certs.
    "whitelist": "whitelist.json",                                     // Path to custom whitelist for server
    "blacklist": null,                                                 // Path to custom blacklist for server
    "realIpHeader": "CF-Connecting-Ip",                                // Header that contains real IP if behind another proxy
    "auth": false,                                                     // If this server should require authorization before connecting
    "authType": "cookies",                                             // Type of authorization to use (form, cookies, basic, custom-header — or an array of them)
    "authPassword": "password",                                        // The password required to connect. This can be a string for a single password, an array of multiple passwords, or an object containing username:password pairs.
    "authPassword": ["password1", "password2", "password3"],           // Array of valid passwords
    "authPassword": {                                                  // Object of usernames and passwords (this will enable user/pass fields in the login form)
        "user": "pass",
        "guest": "1234"
    },                                        
    "customAuthHeader": "X-HTTP-Reverse-Proxy-Authorization",          // Header used for custom header based authorization
    "authCookie": "HTTP-Reverse-Proxy-Authorization",                  // Cookie used for cookie based authorization
    "secureCookies": false,                                          // Set true if HTTPS terminates before the proxy
    "cookieMaxAge": 86400,                                             // How long the authorization cookie lasts
    "forceUri": "/test",                                               // Force a specific URI/path
    "redirect": "https://google.com",                                  // Redirect
    "modifiedHeaders": {                                               // Remove or change HTTP headers, you will probably need to change the Host header to the server hostname and remove any proxy related headers
        "Host": "example.com",
        "X-Forwarded-For": null
    },
    "uriBypass": {                                                     // Bypass URI's and send custom data without connecting to server
        "/robots.txt": {
            "statusCode": 200,                                         // Defaults to 200
            "statusMessage": "OK",                                     // NOTE: This does not default to "OK", "Forbidden", etc
            "headers": { "Content-Type": "text/plain" },               // NOTE: Content-Length is set by default
            "data": "User-agent: *\nDisallow: /"
        }
    },
    "additionalServerOptions": { }                                     // Additional options for when connecting to server, useful for stuff like SNI
}
```

_defaults.json
------------
`_defaults.json` is a special file in the `/services` folder used as a base configuration for all services.

Properties not specified in individual service files will inherit values from `_defaults.json`.

Values defined in services take preference over defaults.

This file supports live changes.

Exact hostnames take precedence over wildcards. A hostname that matches multiple services at the same level is rejected, including when a matching service is disabled.

Service IP lists accept IPv4 and IPv6 addresses and CIDRs. Empty list paths inherit the service defaults. The global and effective service IP policies both apply to the connected peer. A leading proxy must enforce any end-user IP admission policy that depends on forwarded identity.

Client-supplied forwarding headers are stripped. The proxy sets `X-Forwarded-For` to the connected peer or to the validated address from `realIpHeader` when the peer matches `trustedProxyIps`. Trusted ingress must overwrite that header. An ingress request without a valid client address has no generated `X-Forwarded-For`. Ordinary `Origin` headers are preserved by the scaffold. Remove any legacy inherited `"Origin": null` rule when the upstream uses origin validation.

The proxy manages HTTP framing headers and ignores configured overrides for `Content-Length` and hop-by-hop headers. A custom `Host` rewrite must produce a valid authority.

HTTP/1.1 WebSocket requests use the same routing, IP checks, and authentication as other requests. The proxy relays WebSocket frames once the upstream accepts the handshake. Upgraded sockets use the configured `socketIdleTimeoutMs` (60 seconds by default).
