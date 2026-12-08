# Reverse Proxy Configuration

Steps to Setup
---------------------

1. Edit Configuration Files
   - Edit global proxy settings editing `config.json`
   - Add IP ranges to `ip-whitelist.conf` and `ip-blacklist.conf`

2. Create services
   - Edit the defaults editing `_defaults.json`
   - Add files inside the `/services` folder

3. Start the Proxy Server
   - Run the proxy server using the cli command  
    ` $ reverseproxy start `


config.json
--------------------
Global proxy configuration. Customize the following settings in `config.json`:

- **Port**: Set the listening port for the proxy server (default: 80).
- **Hostname**: Specify the server hostname (default: null).
- **TLS**: Enable HTTPs by providing paths to `key` and `cert` files.
- **Whitelist**: Set the path to `ip-whitelist.conf` for allowed IPs.
- **Blacklist**: Optionally set the path to `ip-blacklist.conf` to block IPs.

- **Trusted ingress** (`trustedProxyIps`): Specify an array of IPv4 or IPv6 addresses and CIDRs for proxies that overwrite the configured client IP header. Leave it empty for direct clients.
- **Request deadlines**: Set `headerTimeoutMs` and `requestBodyTimeoutMs` to adjust the absolute header and upload deadlines in milliseconds. Defaults are 15 seconds and 120 seconds.
- **Admin**: Set `adminPort` and a random password or bearer token in `adminPassword` (legacy `adminToken` is also supported) to enable the UI. Use at least 32 random bytes, for example from `openssl rand -hex 32`. The admin listener accepts loopback addresses. For remote access, use an encrypted tunnel or a trusted TLS terminator that preserves `Host`, and configure `adminOrigin` to match the external HTTPS origin if using a terminator. Restart the proxy after changing admin listener or password settings.

A configured global IP list must be readable and valid at startup. A failed reload keeps the last valid access policy. The admin can edit `.conf` and `.txt` lists inside the working directory and JSON lists under `access-lists/`. Keep that directory and the proxy configuration writable only by trusted local users. Files managed by the admin must be regular files without symlinks or hard links.

Services
---------
Create a JSON file in the `/services` folder for each service you want to expose.

See readme in the services folder for more details.


IP Blocking
------------

You can allow / disallow IPs using whitelist and blacklists

