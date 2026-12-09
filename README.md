# webwhorl

A fast web technology fingerprinter written in Rust, in the spirit of
[WhatWeb](https://github.com/urbanadventurer/WhatWeb). Point it at websites and
it tells you what they run: CMS, frameworks, web servers, languages, JavaScript
libraries, analytics, CDNs, hosting, security headers and more.

```
 ● https://wordpress.org/  200 OK
   2620:109:b00a::4206:2afc · 940 ms · 176.0 KB · 2 requests
   ↳ http://wordpress.org/ ─301→ https://wordpress.org/

   Title       Blog Tool, Publishing Platform, and CMS | WordPress.org
   Server      nginx
   Generator   WordPress 7.3-alpha-65975
   Open Graph  website
   Headers     x-olaf, x-nc
   Page        HTML5 · Frames

   Web server  nginx
   CMS         WordPress 7.3 (wporg-parent-2021, wporg-main-2022)
   Analytics   Google-Tag-Manager (GTM-P24PF4B)
   Security    HSTS (3600) · X-Frame-Options (SAMEORIGIN)
```

## Build

```sh
cargo build --release
./target/release/webwhorl example.com
```

## Usage

```sh
webwhorl example.com https://github.com       # scan targets (http:// assumed)
webwhorl -q 192.168.1.0/24                    # scan a network, hide hosts that fail
webwhorl 10.0.0.1-50:8080                     # IP range on another port
webwhorl -i targets.txt                       # one target per line, # comments ok
cat hosts | webwhorl -i -                     # targets from stdin
webwhorl -v example.com                       # add descriptions and certainty
webwhorl -vv example.com                      # ...and the evidence for each match
webwhorl -a 3 example.com                     # aggressive: extra requests
webwhorl -f brief example.com                 # WhatWeb-style one-liners
webwhorl -f json -o results.json -i list.txt  # JSON array to a file
webwhorl -f jsonl -i list.txt | jq .          # streaming JSON lines
webwhorl -p cms,javascript example.com        # only some plugins/categories
webwhorl -x security example.com              # skip some plugins/categories
webwhorl -p 'optimizely*' example.com         # name prefix: every Optimizely product
webwhorl -g 'api[_-]key=(\w+)' example.com    # grep the page body
webwhorl -l                                   # list plugins
webwhorl -I wordpress                         # show a plugin's matchers
```

Run `webwhorl --help` for every option (proxy, custom headers, user agent,
timeouts, concurrency, redirect policy, body size limit, color).

### IP ranges

Targets can be IP ranges, which expand to one target per address:

| Form | Example |
|------|---------|
| CIDR | `192.168.1.0/24`, `2001:db8::/120` |
| Full range | `10.0.0.250-10.0.1.5` |
| Last-octet range | `10.0.0.1-50` |
| With scheme and/or port (IPv4) | `https://10.0.0.0/28:8443` |

IPv4 networks larger than /31 skip the network and broadcast addresses. One
range can hold at most 65,536 addresses. Hosts with no web server show as
errors, so add `-q` when sweeping a network, and lower `--timeout` to keep
dead addresses fast.

### GeoIP and ASN

Each scanned IP is looked up in local MaxMind-format (`.mmdb`) databases, so
no address is sent to an outside service. webwhorl finds these automatically
in `$WEBWHORL_GEOIP_DIR`, `~/.local/share/webwhorl`, `~/.local/share/GeoIP`,
`/usr/local/share/GeoIP`, `/usr/share/GeoIP` and `/var/lib/GeoIP`:

* location: `GeoIP2-City`, `GeoLite2-City`, `dbip-city-lite`, then the
  `-Country` equivalents (the first one found is used)
* network: `GeoLite2-ASN`, `GeoIP2-ASN`, `dbip-asn-lite`

Or name them with `--geoip-db FILE` / `--asn-db FILE`. Turn lookups off with
`--no-geoip`, and use `-v` to see which files were loaded. Free databases:
[DB-IP Lite](https://db-ip.com/db/lite.php) (no account, CC BY 4.0) or
[MaxMind GeoLite2](https://dev.maxmind.com/geoip/geolite2-free-geolocation-data)
(free account). Many distributions package one of them.

Pretty output adds the place and network after the IP. Brief output adds
WhatWeb's `Country[UNITED STATES][US]` plus `ASN[AS13335 Cloudflare, Inc.]`,
and JSON gets a `geo` object. For sites behind a CDN, the IP (and so the
location) is the CDN edge you reached, not the origin server.

### Aggression levels

| Level | Behaviour |
|-------|-----------|
| `1` (default) | Stealthy: one request per target, plus redirects. |
| `3` | Aggressive: plugins that matched passively make extra requests (e.g. `/wp-login.php`, `/feed/`) to confirm and find versions. The favicon is fetched and its MD5 reported. |
| `4` | Heavy: every plugin with extra checks makes its requests, matched or not. This includes the exposure checks (`.git/`, `.env`, `.DS_Store`, `phpinfo`, `server-status`) and `security.txt`, which have nothing to match passively. |

Status-code-only checks are skipped when a request for a random nonexistent
path returns that same status, so sites that answer 200 to everything don't
light up every plugin.

### Redirects

`--follow-redirect` takes `never`, `http-only`, `meta-only`, `same-site` or
`always` (default). HTTP 3xx and `<meta http-equiv="refresh">` redirects are
both followed, up to `--max-redirects` (10). The chain is shown in the output,
and the final page is the one analysed.

### Output formats

* `pretty`: grouped by category, aligned, wrapped to the terminal, colored
  when writing to a terminal (`--color always|never` to override, and
  `NO_COLOR` is respected). Facts about the page (title, server, cookies…) are
  listed first, then technologies by category. A `?` marks a detection with
  less than full certainty.
* `brief`: WhatWeb-compatible, one line per URL and per redirect hop.
* `json` / `jsonl`: every field, including the evidence for each detection.

## Plugins

Signatures are declarative TOML files in [`plugins/`](plugins), compiled into
the binary. Load your own with `--plugin-dir DIR` (a plugin with the same name
as a built-in one replaces it).

```toml
category = "cms"          # default category for the plugins in this file

[[plugin]]
name = "WordPress"
description = "The most widely used CMS"
website = "https://wordpress.org"
matches = [
  { search = "meta:generator", regex = '^WordPress(?: ([\d.]+))?', version = 1 },
  { regex = '/wp-includes/' },
  { search = "cookie", regex = '^wordpress_logged_in', certainty = 75 },
  { url = "/wp-login.php", regex = 'id="wp-submit"' },
]
```

A plugin is detected when any matcher hits. Matcher fields:

| Field | Meaning |
|-------|---------|
| `search` | What to look at: `body` (default), `headers` (all, raw), `header:<name>`, `title`, `url`, `cookie` (each Set-Cookie), `meta:<name>` (by name/property/http-equiv), `script` (each `<script src>`), `favicon`. |
| `regex` / `text` / `md5` | The pattern: a [Rust regex](https://docs.rs/regex/latest/regex/#syntax), a case-sensitive substring, or the MD5 of the response body. Use one. |
| `status` | Only match when the response has this status. On its own it is a status-only check. |
| `url` | Request this path (relative to the scanned page) and match against that response. Runs only at aggression 3+. |
| `version`, `string`, `os`, `module`, `account` | What to report: a capture group number, or a literal string. |
| `certainty` | 1–100 (default 100). Shown as `?` below 100. |
| `all` | Report every match in the item, not just the first. |
| `exclude` | Drop matches whose full text matches this regex. |

Categories: `info`, `server`, `language`, `framework`, `cms`, `ecommerce`,
`apps`, `javascript`, `analytics`, `widgets`, `cdn`, `hosting`, `security`,
`other`. Plugins in `info` show as labelled rows (set `label` to name the row).

Patterns are validated at load time: bad regexes, missing capture groups and
unknown fields are reported with the plugin's name. `cargo test` checks the
built-in set.

## Differences from WhatWeb

* Plugins are TOML data instead of Ruby code. There are fewer built-in
  signatures than WhatWeb's ~1800 plugins, but adding one takes only a few lines.
* Only the final page of a redirect chain is analysed. The hops are listed.
* Requests run concurrently (`-t`, default 25 targets at once), and the
  aggressive checks for each target run in parallel.
