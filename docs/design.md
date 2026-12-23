# PK95 DynDNS – Design

Status: **implemented, 1.0** (2026-12-04). The decisions of the master session are in section 13.
API: `docs/api.md`.

## 1. Goal

A container that PK95 Core starts as an app. It keeps the dynamic DNS records of the home network up to date:
it finds the current public IPv4 address and the IPv6 addresses, and tells the DNS provider when they change.

v1 scope:

- Several providers at once, chosen per entry: spDYN/SPDNS (Securepoint), Cloudflare, IPv64.net, DuckDNS, deSEC,
  Hetzner DNS, IONOS, Strato, Dynu, No-IP, all-inkl, plus a generic DynDNS2 provider and a generic URL provider.
- IPv4, IPv6 or both per entry. IPv6 either the LXC's own address or *prefix + interface ID* for a host behind
  the router (e.g. a NAS behind a FRITZ!Box).
- IP detection through external services with a fallback chain and plausibility checks; optionally from the
  FRITZ!Box (UPnP IGD / TR-064) or from a local interface.
- Update only on change, forced refresh every N days, backoff and lockout protection on provider errors.
- Secrets encrypted at rest, never in logs, API answers or events.
- Core mode: manifest with menu, events, dashboard figures, backup capability.

Not in scope: being a DNS server, managing whole zones, acting as a DDNS server for other routers (RFC 2136 / own
`/nic/update` endpoint), certificates, an own web UI in v1 (section 11).

App id **`dyndns`** (repo `pk95dyndns`, image `ghcr.io/philippkuhlmann/pk95-dyndns`, Core module `dyndns`),
port **8470**.

## 2. Structure

Go, like PK95 DNS and PK95 Proxy: one static binary, AES-GCM from the standard library (`crypto/aes`,
`crypto/cipher`), `net/http` for the API and the providers. Python (as in pk95file) would need the `cryptography`
package for AES-GCM; pk95file only uses Python because of the Samba bindings, which this app does not need.

Dependencies: `modernc.org/sqlite` (no cgo), `golang.org/x/crypto/bcrypt` for the UI password hash. Nothing else
without need. `go test -race ./...`, `gofmt`, `go vet`.

```
main.go                     env → app.Run
internal/config             env, settings struct, defaults, validation
internal/store              SQLite (WAL): accounts, entries, history, settings, ip state, event outbox; migrations
internal/secrets            key loading/creation, AES-256-GCM seal/open, redaction helper for logs
internal/ipdetect           sources (HTTP services, interface, FRITZ!Box), fallback chain, plausibility, consensus
internal/netinfo            /proc/net/if_inet6 parser, default route interface, prefix + IID composition
internal/fritzbox           UPnP IGD and TR-064 SOAP client (no external library)
internal/provider           Provider interface, registry, field catalog; one file per provider
internal/provider/dyndns2   shared DynDNS2 client + response parser (spDYN, Strato, Dynu, No-IP, all-inkl, generic)
internal/scheduler          check loop, per-entry state machine, backoff, forced refresh, per-account serialisation
internal/events             outbox → POST {PK95_CORE_URL}/api/v1/events, retry up to 1 h
internal/api                HTTP API (docs/api.md), Bearer auth, /core/*
internal/ui                 optional web UI: login, session, pages, /ui-api → /api (section 11)
```

Processes: `tini` → `pk95dyndns`. Goroutines: HTTP server, scheduler, event sender.

Image: `debian:trixie-slim` with `ca-certificates`, `tzdata`, `tini` (same base as pk95dns).

## 3. Data model

SQLite at `/var/lib/pk95dyndns/pk95dyndns.db` (volume `data`). Timestamps are Unix ms.

### Account („Konto“): credentials per provider

| column | meaning |
|---|---|
| `id` | integer |
| `name` | display name, unique („Cloudflare privat“) |
| `provider` | provider id (`spdyn`, `cloudflare`, `ipv64`, `duckdns`, `desec`, `hetzner`, `ionos`, `strato`, `dynu`, `noip`, `allinkl`, `dyndns2`, `url`) |
| `config` | JSON of the provider's non-secret fields (e.g. `username`, `server`) |
| `secrets` | AES-GCM ciphertext of a JSON object with the provider's secret fields (`password`, `token`, …) |
| `state` | `ok` \| `auth_failed` |
| `state_message`, `state_at` | last auth problem (German, sanitised) |
| `created_at`, `updated_at` | |

One account can serve several entries (one Cloudflare token for many records, one deSEC token for several names).
Providers whose credential is bound to one hostname (spDYN update token, IPv64 domain key) still use an account;
the UI simply shows one entry per account in the common case.

### Entry („Eintrag“): one DNS name

| column | meaning |
|---|---|
| `id` | integer |
| `hostname` | FQDN (`home.example.com`); for DuckDNS the subdomain is derived |
| `account_id` | → account |
| `ip_version` | `ipv4` \| `ipv6` \| `both` |
| `ipv6_mode` | `host` (the detected IPv6 of this LXC) \| `prefix` (detected prefix + `ipv6_iid`) |
| `ipv6_iid` | interface ID for `prefix`, e.g. `::211:32ff:fe12:3456` (lower 64 bits) |
| `options` | JSON of provider-specific entry options (Cloudflare `zone`, `proxied`, `ttl`, `create_missing` …) |
| `enabled` | bool |
| `state` | `pending` \| `ok` \| `retrying` \| `blocked` \| `disabled` |
| `block_reason` | `badauth` \| `nohost` \| `notfqdn` \| `abuse` \| `badagent` \| `numhost` \| `notyours` \| `limit` \| `config` \| `""` |
| `last_ipv4`, `last_ipv6` | the addresses the provider last accepted (`good`/`nochg`) |
| `last_update_at` | last successful update (also `nochg`) |
| `last_attempt_at`, `next_attempt_at`, `fail_count`, `last_error` | backoff state |

### History („Verlauf“)

One row per provider request and per detected IP change:

| column | meaning |
|---|---|
| `id`, `at` | |
| `kind` | `update` \| `ip_change` \| `detect_failed` |
| `entry_id`, `hostname`, `provider` | copied, so the row stays readable after the entry is deleted |
| `family` | `ipv4` \| `ipv6` \| `both` |
| `old_ip`, `new_ip` | |
| `trigger` | `change` \| `forced` \| `manual` \| `retry` |
| `result` | `ok` \| `error` \| `blocked` |
| `code` | normalised code (`good`, `nochg`, `badauth`, `nohost`, `abuse`, `911`, `http_429`, `timeout` …) |
| `message` | German text, sanitised (no secrets, no full URLs) |
| `duration_ms` | |

Retention: 90 days (setting `history_days`) and at most 20,000 rows, pruned daily.

### Other tables

`kv` (key/value JSON): `settings`, `ip_state` (current IPv4, IPv6 host address and prefix with source and time)
and the encrypted FRITZ!Box password. The schema version is SQLite's `user_version`. Events are not stored (section 8).

## 4. IP detection

Detection runs once per check for the whole app, not per entry. Results:
`ipv4`, `ipv6_host` (global IPv6 of the LXC), `ipv6_prefix` (e.g. `2001:db8:1234:5600::/64`).

### IPv4 sources (setting `ipv4_sources`, ordered)

| id | how |
|---|---|
| `http` | external services in order, over IPv4 only (dialer forced to `tcp4`): `https://api.ipify.org`, `https://ipv4.icanhazip.com`, `https://v4.ident.me`, `https://1.1.1.1/cdn-cgi/trace` (`ip=` line). The list is editable (setting `ipv4_services`). |
| `fritzbox` | UPnP IGD `WANIPConnection:1#GetExternalIPAddress` (no login; needs „Statusinformationen über UPnP übertragen“ on the FRITZ!Box) or TR-064 with login |

Default: `["http"]`. With `["fritzbox", "http"]` the FRITZ!Box is asked first and HTTP is the fallback.

### IPv6 sources (setting `ipv6_sources`, ordered)

| id | gives | how |
|---|---|---|
| `interface` | host address and prefix | global addresses of an interface (setting `ipv6_interface`, empty = the interface of the IPv6 default route) from `/proc/net/if_inet6`. Skips temporary (privacy), deprecated, tentative and DAD-failed addresses, link-local and ULA (`fc00::/7`). Prefers a stable address (EUI-64 or stable-privacy); among equal ones the address of a prefix the router still renews (remaining preferred lifetime from netlink, Linux only; more than 30 minutes behind the longest one = a prefix no longer announced, e.g. after a router crash), then the lowest address. Prefix = the address with its prefix length (normally /64). |
| `http` | host address | services over `tcp6`: `https://api6.ipify.org`, `https://ipv6.icanhazip.com`, `https://v6.ident.me`. With privacy extensions this is the *temporary* source address, so `interface` comes first by default. |
| `fritzbox` | prefix | `X_AVM_DE_GetIPv6Prefix` (the prefix the FRITZ!Box got delegated, e.g. a /56); the LAN /64 is then taken from the LXC's interface if it lies inside it |

Default: `["interface", "http"]`.

### Prefix + interface ID (hosts behind the router)

For an entry with `ipv6_mode: prefix` the app combines the upper 64 bits of `ipv6_prefix` with the lower 64 bits of
`ipv6_iid`: prefix `2001:db8:1234:5600::/64` + IID `::211:32ff:fe12:3456` → `2001:db8:1234:5600:211:32ff:fe12:3456`.
This is what a FRITZ!Box user needs for a NAS or camera behind it: the FRITZ!Box opens IPv6 ports per host, and the
host's IID stays the same when the host uses EUI-64 or a fixed IID. Only prefixes of /64 or shorter are accepted.
`GET /api/interfaces` lets the UI show the current prefix and a preview of the resulting address.

### Plausibility

A detected address is accepted only if:

- it parses and has the requested family (an IPv4-mapped IPv6 is rejected);
- it is global unicast: not private (RFC 1918, ULA), loopback, link-local, multicast, unspecified, reserved,
  benchmark (198.18/15) or documentation range (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`,
  `2001:db8::/32`). The test suite turns the documentation-range check off;
- for HTTP sources the body is just one address (trimmed, at most 64 bytes read). An HTML error page is a failure.

**CGNAT** (`100.64.0.0/10`, e.g. DS-Lite or a mobile uplink): the address is not used for updates. Status warning
„Der Anschluss hat keine öffentliche IPv4-Adresse (CGNAT/DS-Lite). IPv4-Einträge können nicht aktualisiert werden.“
and event `dyndns.ip.cgnat` once. IPv6 keeps working.

**Consensus on change:** if an HTTP source reports an address that differs from the last known one, a second,
*different* source must confirm it before the change counts. This protects against a service that answers with a
proxy address or garbage. Sources that disagree → no update, a warning, and the next check tries again. If only one
source is reachable, it is trusted after it reported the same new address in two consecutive checks.
`interface` and `fritzbox` are local and need no confirmation.

Timeouts: 5 s per source, at most 3 sources per family and check. All HTTP requests send
`User-Agent: PK95-DynDNS/<version> (+https://github.com/philippkuhlmann/pk95dyndns)`.

## 5. Updates

### Check loop

- Every `check_interval_minutes` (default **5**, 1–60) plus up to 10 % jitter: detect, then walk the active entries.
- An entry is updated when
  1. the address it needs (IPv4 and/or the computed IPv6) differs from `last_ipv4`/`last_ipv6` (trigger `change`), or
  2. `last_update_at` is older than `force_update_days` (default **7**, 0 = off, at most 60; No-IP free hosts and
     some providers expire names that are never refreshed) (trigger `forced`), or
  3. the user pressed „Jetzt aktualisieren“, or the entry or its account was just created or edited (trigger `manual`).
- Never send the same address again just because a check ran: DynDNS2 providers treat repeated `nochg` as abuse.
- A container restart triggers no update unless one of the rules above holds (no update storm).
- Requests of one account run one after another, at least 2 s apart. Different accounts run in parallel (at most 4).
- Optional DNS cross-check (setting `dns_verify`, default off): resolves the entry through a public resolver. If the
  answer differs from `last_ipv*` for more than 3 checks in a row (longer than any sensible TTL), the entry is updated
  again. This catches records someone changed by hand. The same address is repeated at most twice (from v1.7): if the
  public DNS still differs after that (a provider that proxies the name, a rewriting resolver), the engine stops
  repeating it, remembers that across restarts (kv `dns_repeats`) and the status shows the warning `dns_differs`. A
  new address is sent as always, and a matching answer ends the hold.

### Both families in one request

`both` is sent as **one** request where the provider supports it (deSEC `myipv4` + `myipv6`, IPv64 `ip` + `ip6`,
DuckDNS `ip` + `ipv6`, Dynu `myip` + `myipv6`, DynDNS2 servers that accept `myip=<v4>,<v6>`), otherwise as two.
If one family is not available (e.g. no IPv6 detected), the entry updates the other family only and keeps the old
record where the provider allows it (deSEC `preserve`), with a warning on the entry.

### Result classes

Every provider adapter maps its answer to one class:

| class | examples | reaction |
|---|---|---|
| `ok` | `good <ip>`, `nochg <ip>`, HTTP 200 with the new content (APIs) | store `last_ip*`, `fail_count = 0`, state `ok` |
| `transient` | network error, timeout, HTTP 5xx, `911`, `dnserr`, HTTP 429 | retry with backoff |
| `auth` | `badauth`, HTTP 401/403 (except an HTML page without `WWW-Authenticate`, e.g. maintenance: transient, again after 30 min), Cloudflare invalid token | **account** → `auth_failed`, all its entries `blocked` (`badauth`) |
| `entry` | `nohost`, `notfqdn`, `numhost`, `!yours`, zone or record not found (without `create_missing`) | entry `blocked` with the reason |
| `abuse` | `abuse`, `badagent`, `!donator` | entry `blocked`; for `abuse` also no request to that account for 24 h |

`blocked` and `auth_failed` are sticky: no request goes out until the user edits the entry or account or presses
„Erneut versuchen“ (`POST /api/entries/{id}/reset`). Many providers lock an account after repeated bad logins, so
retrying `badauth` automatically would make it worse. DuckDNS answers only `OK`/`KO`; `KO` is treated as `auth`
because it cannot be told apart.

### Backoff

Transient errors: 1, 2, 5, 10, 30, 60 min, then every 60 min (`next_attempt_at`). At least 30 min after `911` and
`dnserr` (DynDNS2 spec). `Retry-After` is honoured (capped at 6 h). Backoff is per entry; a check does not reset it,
a manual update does. After 3 transient failures in a row `dyndns.update.failed` is sent once; the next success sends
`dyndns.update.recovered`.

Safety net: at most `max_updates_per_day` (default 48) requests per entry in 24 h. Above that the entry is `blocked`
with reason `limit` and the message „Zu viele Aktualisierungen in 24 Stunden – bitte Einstellungen prüfen.“
(this would only happen through a bug or a flapping IP). If the database cannot be written (full disk), the engine keeps
the result of an update in memory and saves it with the next check that works; it does not send the address again. Repeats of an unchanged address that nobody asked for (DNS
cross-check, weekly refresh; history trigger `forced` with `old_ip` = `new_ip`) do not count: the engine limits them
itself, so they never stop real changes. At start, entries that the limit stopped mainly because of such repeats
(before v1.7) are released.

## 6. Providers

Each provider declares: id, German name, fields (account and entry level, with type, `secret` flag, label, help,
validation), supported families, whether both families go in one request, whether it can create records, and
whether credentials can be tested without an update. The Core UI builds its forms from `GET /api/providers`.

| id | name | protocol | account fields (**secret**) | entry options |
|---|---|---|---|---|
| `spdyn` | spDYN / SPDNS (Securepoint) | DynDNS2, `https://update.spdyn.de/nic/update`, Basic auth | `username` (account or hostname), **`password`** (password or update token) | – |
| `cloudflare` | Cloudflare | API v4, `Authorization: Bearer` | **`token`** (API token with *Zone → DNS → Edit*) | `zone` (empty = found by walking up the hostname with `GET /zones?name=`), `ttl` (0 = unchanged, 1 = auto), `proxied` (keep / on / off), `create_missing` |
| `ipv64` | IPv64.net | `https://ipv64.net/nic/update?key=…&domain=…&ip=…&ip6=…` | **`key`** (DynDNS update key) | – |
| `duckdns` | DuckDNS | `https://www.duckdns.org/update?domains=…&token=…&ip=…&ipv6=…&verbose=true` | **`token`** | – (hostname `name.duckdns.org`; `ip_version` `ipv4` or `both`, DuckDNS cannot drop the IPv4 address: without a current own IPv4 the published one is sent again, never an empty `ip=`, which would publish the source address) |
| `desec` | deSEC | `https://update.dedyn.io/?hostname=…&myipv4=…&myipv6=…`, Basic auth | `username` (empty = hostname), **`token`** | – |
| `hetzner` | Hetzner DNS | Hetzner Cloud API, RRSet `set_records`, `Authorization: Bearer` | **`token`** | `zone`, `ttl`, `create_missing` |
| `ionos` | IONOS | Hosting API: `POST https://api.hosting.ionos.com/dns/v1/dyndns` (`X-API-Key: prefix.secret`) returns an update URL for the hostname; the app keeps the URL (encrypted) and calls it with the addresses. One DynDNS configuration per API key, so one entry per account (`max_entries: 1`) | **`api_key`** | – |
| `strato` | Strato | DynDNS2, `https://dyndns.strato.com/nic/update`, Basic auth | `username` (domain), **`password`** (DynDNS password) | – |
| `dynu` | Dynu | DynDNS2 + `myipv6`, `https://api.dynu.com/nic/update`, Basic auth | `username`, **`password`** | – |
| `noip` | No-IP | DynDNS2, `https://dynupdate.no-ip.com/nic/update`, Basic auth, mandatory User-Agent | `username` (or DDNS key user), **`password`** | – |
| `allinkl` | all-inkl (KAS) | DynDNS2, `https://dyndns.kasserver.com/`, Basic auth | `username` (DDNS user from KAS), **`password`** | – |
| `dyndns2` | Generisch (DynDNS2) | any DynDNS2 server | `server` (https URL of `/nic/update`), `username`, **`password`**, `ipv6_param` (`myip` combined \| `myipv6` \| separate requests) | – |
| `url` | Generisch (URL) | any HTTP(S) URL | **`url`** template, `method` (GET/POST), `body` template, `success_pattern` (regex on the body, empty = any 2xx) | – |

URL template placeholders: `{hostname}`, `{ipv4}`, `{ipv6}`, `{username}`, `{password}` (URL-encoded). The template is
a secret because it usually contains the token. `https://` only, except for private addresses (a router in the LAN).

DynDNS2 response parser (shared): reads the answer line for the hostname. `good`/`nochg` → ok; `badauth`,
`badagent`, `!donator`, `notfqdn`, `nohost`, `numhost`, `abuse`, `!yours`, `dnserr`, `911` as in section 5. An unknown
answer with HTTP 2xx counts as `transient`, with the first 200 sanitised characters in the history.

**To verify while building** (against the current provider docs and, where possible, a test account, not guessed in
code): spDYN, Strato and all-inkl parameter names for IPv6 and combined updates; IPv64's rate-limit answer;
Hetzner, where the old `dns.hetzner.com` API is being replaced by the Cloud API (v1 targets the Cloud API only unless
decided otherwise); the lifetime of IONOS update URLs. Each adapter notes the doc URL it was checked against.

## 7. Secrets

- **What:** account `secrets` (password, token, key, URL template), the IONOS update URL per entry, and the
  FRITZ!Box TR-064 password in `settings`.
- **Encryption:** AES-256-GCM, a random 12-byte nonce per value, additional data `table:id:field`, so a ciphertext
  cannot be moved to another row. Stored as `v1:<base64(nonce|ciphertext)>`.
- **Key:** `PK95DYNDNS_SECRET_KEY` (base64, 32 bytes) if set; otherwise the app creates
  `/var/lib/pk95dyndns/secret.key` (0600) on first start. The honest limit: with the key file in the same volume,
  the encryption protects against leaking the database file alone (export, copy, support upload), not against
  someone with the whole volume or Core's backup archive. Better (open point 2): Core passes the key from a setting
  it generates once and keeps encrypted with its `app.key`. Then an app backup is useless without Core.
- **Never in logs:** the HTTP client logs method, host and path only. Query strings are dropped, and
  `Authorization` is never logged. A redactor replaces every known secret value (also URL-encoded and base64) in error
  texts and provider answers before they reach the log or the history, because some providers echo the token.
- **Never in API answers:** secret fields come back as `{"set": true}`. On `PUT`, a missing secret field keeps the
  stored value, a string replaces it, and `null` clears an optional one.
- **Never in events:** events carry ids, hostnames, provider ids, IPs and normalised codes only.
- Tests check all three with a sentinel token (section 12).

## 8. Core mode

Env from Core: `PK95_CORE_MODE`, `PK95_CORE_URL`, `PK95_CORE_TOKEN`, `TZ`. Own env:
`PK95DYNDNS_LISTEN` (`0.0.0.0:8470`), `PK95DYNDNS_DATA_DIR` (`/var/lib/pk95dyndns`), `PK95DYNDNS_SECRET_KEY`
(optional), `PK95DYNDNS_TOKEN` (standalone only).

Manifest, menu, events and dashboard: see `docs/api.md`. Events are sent once per state change, never per check,
and buffered in memory for up to 1 h (at most 500, retried every 30 s; `422` from Core drops the event). A restart
loses undelivered events; the state they describe stays visible in `/api/status`.

Backup: `POST /core/backup/prepare` → `wal_checkpoint(TRUNCATE)` and the scheduler pauses until the container stops
(it resumes after 10 min if Core does not stop it). The volume `data` holds everything.

## 9. Health and status

- `GET /core/health` → `200` as soon as the database is open and migrated, regardless of providers or internet access.
- `GET /api/status`: version, Core mode, scheduler state, last/next check, current addresses with their source,
  detection state per family, entry counts by state, and warnings (German, with codes: `cgnat`, `no_ipv6`,
  `detection_failed`, `auth_failed`, `blocked`).
- `GET /api/dashboard`: the figures for Core's overview page.

## 10. Network

**Recommendation: `network_mode: host`, no capabilities.**

| need | bridge | host |
|---|---|---|
| public IPv4 via HTTP services | works (NAT through the LXC) | works |
| outgoing IPv6 to providers and IPv6 HTTP sources | only with IPv6 enabled in the Docker daemon and an IPv6 subnet on the `pk95` network. Core sets up neither, and Docker in the LXC has no IPv6 by default | works with the LXC's own IPv6 |
| IPv6 address and prefix from the LXC's interface (`interface` source, prefix + IID) | **impossible**: the container only sees its own veth | `/proc/net/if_inet6` shows the LXC's interfaces |
| FRITZ!Box UPnP/TR-064 | works (plain HTTP to the router) | works |

IPv6 is a core requirement (hosts behind a FRITZ!Box are often reachable over IPv6 only), so host mode is needed.
No `NET_ADMIN`/`NET_RAW`: the app only reads interfaces and opens outgoing connections. It listens on
`0.0.0.0:8470` (admin API, Bearer token). Core reaches it at `http://host.docker.internal:8470`, and the app
reaches Core at `http://127.0.0.1:8080` (`host_core_url`). If an IPv4-only bridge variant is preferred, the app still
runs, but IPv6 entries stay `blocked` with reason `config` and a clear message.

Catalog draft (`PK95Core/catalog/dyndns.yaml`, written by the Core session):

```yaml
# PK95 DynDNS (repo pk95dyndns): keeps dynamic DNS records up to date (IPv4/IPv6, many providers).
# Host network: reads the LXC's IPv6 addresses and prefix and talks IPv6 to the providers. No capabilities.
id: dyndns
name: PK95 DynDNS
summary: Hält DynDNS-Einträge (IPv4 und IPv6) bei spDYN, Cloudflare, IPv64, deSEC, DuckDNS und weiteren Anbietern automatisch aktuell.
image: ghcr.io/philippkuhlmann/pk95-dyndns
tag: latest
port: 8470
icon: globe
module: dyndns
health: /core/health
network_mode: host
volumes:
  - name: data
    target: /var/lib/pk95dyndns
env:
  PK95DYNDNS_LISTEN: 0.0.0.0:8470
  PK95DYNDNS_DATA_DIR: /var/lib/pk95dyndns
  # PK95DYNDNS_SECRET_KEY: "{setting:dyndns_secret_key|}"   # open point 2
```

## 11. Standalone mode

Without `PK95_CORE_MODE` the app runs the same scheduler and API, protected by `PK95DYNDNS_TOKEN` (≥ 32 chars).
Without that token only `/core/health` answers. Notifications only go to the log.

**Own web UI (from v1.1, optional).** With `PK95_UI_PASSWORD` or `PK95_UI_PASSWORD_HASH` (bcrypt) set,
`internal/ui` wraps the API handler; without them `main` serves the API exactly as before, under Core too.

- Design (from v1.8): PK95 Design, the package `ui/` of `~/code/pk95design` copied unchanged to
  `internal/ui/web/ui` (only DynDNS's logo and drawing), served under `/ui/`; built like PK95 Time. The pages
  render on the server (`web/templates`, `pages.go`) from the API, called in-process with the session (`u.get`);
  `web/static/dyndns.js` (plain JS) does what only DynDNS does: the entry and account dialogs with the provider's
  fields, row actions, filters in the address, the settings forms, passkeys. After an action and every 30 to 60 s
  it reloads the page part `[data-page]` (swap), but never while a dialog is open, a form has unsaved input or a
  field has the focus; a lost connection shows the design's notice, an expired sign-in with unsaved input a note
  instead of the login. `web/static/dyndns.css` holds the few things no block covers. The pages link the files
  with `?v=<version>` (kept a week), anything else revalidates by its ETag, so an update never shows old styles.
  The pages mirror Core's DynDNS module (titles, texts, columns, order).
- Error pages of the web interface in PK95 Design: 404 (a page that does not exist; /api, /core and /ui-api keep
  JSON), 419 (a form that ran out, e.g. logging out with an old token), 429 (too many failed logins, the button
  counts down), 403 and 500.
- Login page (from v1.6): from 1024 px on the design's drawing next to the sheet, `/ui/plans/dyndns.svg` or
  `dyndns-dark.svg` by theme; narrower pages show (and load) the sheet alone. Served without a login as
  `image/svg+xml`, styles are inside the file.
- Login as in Core: one user (`PK95_UI_USER`, default `admin`), constant-time comparison, every attempt counted before the check (a right password uses none), 8 failures per IP and per
  user name in 10 minutes, then 429; 800 ms pause after each failure. Behind a reverse proxy (from v1.5,
  `PK95_TRUSTED_PROXIES`, IPs or CIDRs, not under Core): if the peer is in the list, the address is the rightmost
  one in `X-Forwarded-For` that is not in it; no header or an invalid entry: the peer. Then only the address counts,
  not the user name (there is one user, so one visitor could lock out all), and IPv6 counts by /64. Without the
  variable the header is ignored. Login form CSRF by double submit (cookie
  `pk95dyndns_login` and field `csrf_token`).
- Session: cookie `pk95dyndns_session`, HttpOnly, SameSite=Strict, Secure behind HTTPS (TLS or
  `X-Forwarded-Proto: https`); 64 sessions. Without "Angemeldet bleiben" (`remember`) it is a browser-session cookie,
  in memory only, 12 h idle, 7 days at most. With `remember=1` (password or passkey) the cookie has Max-Age 30 days,
  the session ends 30 days after the login, and it survives restarts (the nightly auto-update restarts the
  container): `ui-sessions.json` in the data directory (0600, written to a temp file, synced and renamed) holds the
  SHA-256 of each cookie value, never the value, the user and the start, plus a bcrypt of SHA-256(user, password
  setting); another user or password drops them all. Expired sessions leave the file on the next start and on every
  change. A restored session gets a new CSRF token and an unconfirmed password.
- Passkeys (from v1.2, as in Core v1.38.3, `ui-kit/README.md` → Passkeys), with `github.com/go-webauthn/webauthn`.
  Only with `PK95_UI_URL` (https, or http://localhost): relying party id = its host, origin = its origin, name
  "PK95 DynDNS"; without it, over plain HTTP or with an IP address every passkey path answers 404. Discoverable
  credentials (`residentKey: required`), `userVerification: preferred`, `attestation: none`. Offered only through
  the button below the login form: the user name field has `autocomplete="username"` without `webauthn`, so the
  browser suggests no passkey there (no conditional UI, Core v1.38.3). The library checks
  origin, rp id, challenge, signature and the counter, a clone warning is refused. kv `ui:passkeys` holds a random
  32-byte user handle and per passkey the credential record (id, public key, counter, transports, AAGUID), name
  (1–60 characters), created_at and last_used_at (Unix seconds). Challenges are single-use and expire after
  5 minutes: login challenges in memory keyed by the login page's cookie (its CSRF token goes in `X-CSRF-Token`),
  registration challenges in the session. A failed passkey login counts against the per-IP login limit.
- `/account` (user menu "Passkeys"): `GET /account/passkeys`, `GET /account/passkeys/options`,
  `POST /account/passkeys`, `DELETE /account/passkeys/{id}`, `POST /account/confirm`. All need the session (401)
  and its CSRF token (403). Adding and removing need the password given in the last 15 minutes (a password login or
  `/account/confirm` counts, a passkey login does not), otherwise 423; `/account/confirm` shares the login limit.
  Keys, challenges and credentials are never logged.
- Data: the pages call `/ui-api/<route>`, which the UI passes in-process to `/api/<route>` marked as trusted
  (`api.Trusted`, a context value no request can set). Every method other than GET needs the session's CSRF token
  in `X-CSRF-Token`. The API token never reaches the browser; `/api/` keeps asking for it.
- Secrets stay write-only: the API only returns `{"set": true}`, the forms send a value only when one is typed.
- Headers: CSP without inline scripts (`script-src 'self'`), `frame-ancestors 'none'`, nosniff.

**Demo mode (from v1.3, `PK95_DEMO=1`, read-only from v1.4, as in Core, `ui-kit/README.md` → Demo mode).** Ignored under
Core. `main.setup` then builds the same engine, API and interface against fakes (`internal/demo`); nothing leaves
the process:

- Data: a temporary directory (`os.MkdirTemp`, removed on exit) holds a fresh database, `secret.key`, the session
  file and fake `/proc/net/if_inet6` and `ipv6_route`; the data volume is never created or touched. `demo.Seed`
  writes the accounts, entries, settings, IP state and history of Core's `DyndnsDemo.php` (public IPv4
  198.51.100.24, LAN prefix 2001:db8:4711:10::/64). The history (87 events) is embedded as `history.json`: generated
  once with Core's generator (Mt19937, crc32 "dyndns.history") and checked against Core's own output; times are
  relative to the start. `netx.AllowDocumentation` lets the documentation ranges pass.
- Fakes: `demo.Internet` is the HTTP transport of the detector's IPv4/IPv6 clients and of the FRITZ!Box client
  (engine option `FritzHTTP`): the IP services answer with the demo's address, the FRITZ!Box with its WAN address and
  delegated /48. `demo.Providers` wraps every provider (same info and fields; an update answers `good`, a test as
  the real provider would), `demo.Resolver` answers the DNS check with the last published addresses.
- Guard: `demo.Guard` refuses every other connection and counts it: the providers' HTTP client,
  `http.DefaultTransport` and `net.DefaultResolver`. Core events (`events.Sender`) exist only under Core.
- Interface: login `demo` / `pk95-demo-2026` (no `PK95_UI_PASSWORD` needed), the kit's `PK95:DEMO` blocks (login
  hint, banner on every page; left out otherwise). The passkey list is empty. The login limit stays on.
- Read-only (from v1.4): `demo.ReadOnly` sits in front of the whole app (interface and API) and answers every request
  other than GET and HEAD with 403 `{"error": "In der Demo nicht möglich."}`, unless it is in `demo.AllowedWrites`:
  login, logout, account test, FRITZ!Box test and `ip/detect`, which store nothing. Deny by default: a new route is
  refused until it is listed there with its reason. "Jetzt aktualisieren" is refused, it would save the entry and
  add to the history everyone sees. A GET must never change data.
- Tests (`main_test.go`): one starts the app in demo mode, logs in, opens every page, detects, tests an account and
  the FRITZ!Box and lets the scheduler update and check; then no connection attempt was counted, the data volume does
  not exist and the temporary directory is gone after closing. One walks the route table (`internal/routes` records
  every registered pattern) and expects the 403 for every write that is not allowed, one calls the allowed ones and
  every GET; both compare a dump of the whole database before and after.

## 12. Tests

- **Providers:** each adapter against an `httptest.Server` that records the request (method, path, query, auth
  header, body) and replies with scripted answers. Table tests for every documented answer (`good`, `nochg`,
  `badauth`, `nohost`, `notfqdn`, `abuse`, `911`, `!yours`, HTTP 401/403/404/429/500, timeouts, garbage bodies) →
  expected class and code. Cloudflare/Hetzner: zone lookup, missing record with and without `create_missing`,
  `proxied`/`ttl` kept. IONOS: update URL created once and reused.
- **IP detection:** fake sources (wrong family, private, CGNAT, documentation range, HTML body, timeout, two sources
  disagreeing, one source confirming over two checks); `/proc/net/if_inet6` parser with fixtures (temporary,
  deprecated, tentative, ULA, link-local); prefix + IID composition (/56, /64, invalid IIDs); FRITZ!Box SOAP against a
  mock (IGD without login, TR-064 digest auth, IPv6 prefix).
- **Scheduler and backoff** with a fake clock: update only on change; forced refresh after N days; no update on
  restart; the backoff sequence; `Retry-After`; 30-min minimum after `911`; sticky `blocked`/`auth_failed` until edit
  or reset; account-wide block on `badauth`; per-account serialisation and spacing; daily limit; one event per
  state change.
- **Secrets:** seal/open, additional-data binding, wrong key fails. A sentinel token configured in every provider
  must never appear in captured logs, history rows, API answers or event payloads, error paths included.
- **API:** auth (Core token, constant-time compare, short tokens), validation messages, write-only secrets.
- **Integration:** the engine and API tests run the real store, detector and HTTP clients against mock servers
  in-process. A Docker-level integration job is not part of 1.0; CI builds the image (amd64 + arm64) on every PR.
- No requests to real providers in CI. Real providers: manual acceptance with test accounts before 1.0.

CI as in pk95dns/pk95file: `go vet`, `gofmt -l`, `go test -race ./...`, then the image (amd64 + arm64);
`latest` only from tags `v*`.

## 13. Decisions (master session)

1. **Language:** Go.
2. **Secret key:** key file `secret.key` in the data volume; `PK95DYNDNS_SECRET_KEY` optional. A Core setting
   `dyndns_secret_key` is not part of 1.0.
3. **Port 8470**, app id `dyndns`.
4. **Hetzner:** Cloud API only (the old `dns.hetzner.com` API is not supported).
5. **Standalone UI:** none in 1.0.
6. **Repository:** public, `github.com/PhilippKuhlmann/pk95dyndns`. The master session merges and tags releases.
7. **Menu icons:** `globe`, `list`, `key`, `clock`, `cog` (Core's icon set).
8. **Entries:** with `ip_version: ipv4`, `ipv6_mode` and `ipv6_iid` are optional and ignored.

Not verified against the real services (manual acceptance with test accounts, see README): spDYN with IPv4 and IPv6
in one `myip`, all-inkl `myip6`, the Hetzner RRSet `set_records` action, IPv64 `ip6` with a Bearer key, and how long
IONOS update URLs stay valid.
