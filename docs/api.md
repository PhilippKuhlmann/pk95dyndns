# PK95 DynDNS – HTTP API

Status: **frozen (1.0)** (2026-12-04). Design and reasons: `docs/design.md`.

PK95 DynDNS keeps dynamic DNS records up to date and exposes one JSON admin API for the PK95 Core module `dyndns`
(app protocol v1, see `PK95Core/docs/app-protocol.md`). There is no own web UI. Default listen address
`0.0.0.0:8470` (`PK95DYNDNS_LISTEN`). The container runs with `network_mode: host`.

Frozen with 1.0: status and dashboard, providers, accounts, entries, events. Within them only additive changes are
allowed, as in the other apps.

## Conventions

The same as PK95 AD and PK95 File:

- Request and response bodies are JSON (`Content-Type: application/json`).
- Timestamps are Unix **milliseconds** (integers). `0` means "never/none".
- Errors: `{"error": "German message"}` with a fitting status. Validation errors are
  `422 {"error": "Bitte Eingaben prüfen.", "fields": {"<field>": "German message"}}`. Field names are JSON keys,
  nested as `config.username`, `options.zone`, `secrets.token`.
- `401` without a valid token, `404` unknown account/entry, `413` body over 1 MiB, `415` writing request with a body
  but without `Content-Type: application/json`. Routes without payload accept no body, `{}` and `[]`.
- Accounts and entries are identified by an integer `id`.
- **Secrets are write-only.** Every field a provider marks as `secret` is returned as `{"set": true}` or
  `{"set": false}`, never with its value. On `PUT`: field missing → unchanged; string → replaced; `null` → cleared
  (only for optional secrets; required ones answer `422`).
- Example addresses in this file are documentation ranges (192.0.2.0/24, 203.0.113.0/24, 2001:db8::/32). The running
  app rejects them as detected addresses.

## Authentication

**Core mode** (`PK95_CORE_MODE=1`): every `/api/*` and `/core/*` route except `GET /core/health` needs
`Authorization: Bearer <PK95_CORE_TOKEN>` (constant-time compare; tokens shorter than 32 chars never match).

**Standalone:** `Authorization: Bearer <PK95DYNDNS_TOKEN>` (at least 32 chars). Without `PK95DYNDNS_TOKEN` only
`/core/health` answers.

## Core protocol routes

- `GET /core/health` → `200 {"ok": true, "version": "1.0.0"}` as soon as the database is open and migrated.
- `GET /core/manifest` → below.
- `POST /core/backup/prepare` → `204`. SQLite `wal_checkpoint(TRUNCATE)`; the scheduler pauses until the container
  stops (it resumes after 10 min).

### Manifest

```json
{
  "id": "dyndns",
  "name": "PK95 DynDNS",
  "version": "1.0.0",
  "protocol": 1,
  "icon": "globe",
  "menu": [
    { "key": "overview", "label": "Übersicht", "icon": "globe" },
    { "key": "entries", "label": "Einträge", "icon": "list" },
    { "key": "accounts", "label": "Konten", "icon": "key" },
    { "key": "history", "label": "Verlauf", "icon": "clock" },
    { "key": "settings", "label": "Einstellungen", "icon": "cog" }
  ],
  "capabilities": ["events", "backup"],
  "events": ["dyndns.ip.changed", "dyndns.ip.detection_failed", "dyndns.ip.cgnat",
             "dyndns.update.failed", "dyndns.update.recovered", "dyndns.auth.failed", "dyndns.entry.blocked"]
}
```

The icon names are those of Core's `icon.blade.php`.

### Events

Sent once per state change, never per check. Payloads never contain secrets or provider URLs.

| type | severity | when | `data` |
|---|---|---|---|
| `dyndns.ip.changed` | info | public IPv4, IPv6 host address or IPv6 prefix changed (after the consensus check) | `family` (`ipv4`\|`ipv6`\|`ipv6_prefix`), `old_ip`, `new_ip`, `entries` (number of entries updated) |
| `dyndns.ip.detection_failed` | warning | no source delivered a plausible address for a family in 3 checks in a row | `family`, `sources` (`[{"id", "code"}]`) |
| `dyndns.ip.cgnat` | warning | the IPv4 address is in 100.64.0.0/10 (once until it changes) | `ip` |
| `dyndns.update.failed` | warning | 3 transient failures in a row for an entry | `entry_id`, `hostname`, `provider`, `code` |
| `dyndns.update.recovered` | info | first success after `dyndns.update.failed` | `entry_id`, `hostname`, `down_minutes` |
| `dyndns.auth.failed` | critical | the provider rejected the account's credentials | `account_id`, `account`, `provider`, `entries` |
| `dyndns.entry.blocked` | critical | entry stopped: `nohost`, `notfqdn`, `numhost`, `notyours`, `abuse`, `badagent`, `limit`, `config` | `entry_id`, `hostname`, `provider`, `reason` |

Example:

```json
{
  "type": "dyndns.auth.failed",
  "severity": "critical",
  "title": "DynDNS: Anmeldung bei Cloudflare fehlgeschlagen",
  "body": "Das Konto „Cloudflare privat“ wurde abgelehnt (badauth). 2 Einträge sind angehalten, bis die Zugangsdaten geändert werden.",
  "data": { "account_id": 1, "account": "Cloudflare privat", "provider": "cloudflare", "entries": 2 },
  "occurred_at": "2026-12-04T10:41:00Z"
}
```

## Status and dashboard

### `GET /api/status`

```json
{
  "version": "1.0.0",
  "core_mode": true,
  "started_at": 1764840000000,
  "scheduler": { "state": "running", "last_check_at": 1764843600000, "next_check_at": 1764843900000 },
  "ip": {
    "ipv4": { "address": "203.0.113.10", "source": "http:api.ipify.org", "since": 1764800000000,
              "checked_at": 1764843600000, "state": "ok", "error": "" },
    "ipv6": { "address": "2001:db8:1234:5600:be24:11ff:fe00:1", "source": "interface:eth0",
              "prefix": "2001:db8:1234:5600::/64", "since": 1764800000000,
              "checked_at": 1764843600000, "state": "ok", "error": "" }
  },
  "entries": { "total": 4, "ok": 3, "pending": 0, "retrying": 0, "blocked": 1, "disabled": 0 },
  "warnings": [
    { "level": "critical", "code": "blocked", "message": "Eintrag „nas.example.com“: Der Anbieter kennt den Namen nicht (nohost)." }
  ]
}
```

- `scheduler.state`: `running` | `paused` (backup).
- `ip.*.state`: `ok` | `unconfirmed` (new address waiting for a second source) | `failed` | `cgnat` |
  `off` (no entry uses the family).
- Warning codes: `cgnat`, `no_ipv6`, `detection_failed`, `sources_disagree`, `auth_failed`, `blocked`, `retrying`,
  `dns_differs` (from v1.7: the public DNS keeps another address, the DNS check no longer repeats it).

### `GET /api/dashboard`

The figures for Core's overview page in one cheap call.

```json
{
  "ipv4": "203.0.113.10",
  "ipv6": "2001:db8:1234:5600:be24:11ff:fe00:1",
  "ipv6_prefix": "2001:db8:1234:5600::/64",
  "last_ip_change_at": 1764800000000,
  "entries": { "total": 4, "ok": 3, "problems": 1 },
  "accounts": { "total": 3, "auth_failed": 0 },
  "updates_24h": { "ok": 2, "failed": 1 },
  "last_check_at": 1764843600000,
  "next_check_at": 1764843900000,
  "warnings": [ { "level": "critical", "code": "blocked", "message": "…" } ]
}
```

## Providers

### `GET /api/providers`

The catalog the Core UI builds its forms from. Static per app version.

```json
[
  {
    "id": "cloudflare",
    "name": "Cloudflare",
    "families": ["ipv4", "ipv6"],
    "ip_versions": ["ipv4", "ipv6", "both"],
    "combined": false,
    "can_create": true,
    "can_test": true,
    "max_entries": 0,
    "hostname_suffix": "",
    "help": "API-Token mit der Berechtigung „Zone → DNS → Bearbeiten“ für die betroffene Zone.",
    "docs_url": "https://developers.cloudflare.com/api/",
    "account_fields": [
      { "key": "token", "label": "API-Token", "type": "string", "secret": true, "required": true }
    ],
    "entry_fields": [
      { "key": "zone", "label": "Zone", "type": "string", "required": false,
        "help": "Leer lassen, um die Zone aus dem Hostnamen zu ermitteln." },
      { "key": "ttl", "label": "TTL", "type": "int", "default": 0, "min": 0, "max": 86400,
        "help": "0 = unverändert, 1 = automatisch, sonst 60 bis 86400 Sekunden." },
      { "key": "proxied", "label": "Über Cloudflare leiten", "type": "select", "default": "keep",
        "options": [ { "value": "keep", "label": "Unverändert" }, { "value": "on", "label": "Ja" },
                     { "value": "off", "label": "Nein" } ] },
      { "key": "create_missing", "label": "Eintrag anlegen, falls er fehlt", "type": "bool", "default": false }
    ]
  }
]
```

- Field `type`: `string`, `int`, `bool`, `select`, `url`, `text` (multi-line), `regex`.
- Provider ids: `spdyn`, `cloudflare`, `ipv64`, `duckdns`, `desec`, `hetzner`, `ionos`, `strato`, `dynu`, `noip`,
  `allinkl`, `dyndns2`, `url` (fields per provider: `docs/design.md` §6).
- `combined`: both families go in one request. `can_create`: a missing record can be created.
  `can_test`: the credentials can be checked without changing a record.
- `ip_versions`: the `ip_version` values an entry of this provider may use (DuckDNS: `ipv4`, `both`).
  `max_entries`: entries per account, `0` = unlimited (IONOS: `1`, one DynDNS configuration per API key).
  `hostname_suffix`: required hostname ending, `""` = any (DuckDNS: `.duckdns.org`).

## Accounts

### Account object

```json
{
  "id": 1,
  "name": "Cloudflare privat",
  "provider": "cloudflare",
  "config": {},
  "secrets": { "token": { "set": true } },
  "state": "ok",
  "state_message": "",
  "state_at": 0,
  "entries": 2,
  "created_at": 1764800000000,
  "updated_at": 1764800000000
}
```

`state`: `ok` | `auth_failed`. `config` holds the provider's non-secret `account_fields`, `secrets` the secret ones.

### Routes

- `GET /api/accounts` → `[account, …]`
- `POST /api/accounts` → `201 account`
  ```json
  { "name": "Cloudflare privat", "provider": "cloudflare", "config": {}, "secrets": { "token": "…" } }
  ```
- `GET /api/accounts/{id}` → account
- `PUT /api/accounts/{id}` → account. `provider` cannot change (`422`). Changing `config` or `secrets` resets
  `auth_failed` and unblocks its entries with `block_reason: badauth`; they are updated at the next check.
- `DELETE /api/accounts/{id}` → `204`; `409 {"error": "Das Konto wird von 2 Einträgen verwendet."}` while entries
  use it.
- `POST /api/accounts/{id}/test` → `200 {"ok": true, "message": "Token gültig, 3 Zonen sichtbar."}` or
  `{"ok": false, "code": "badauth", "message": "…"}`. Uses a read-only call where the provider has one (Cloudflare
  token verify, Hetzner and IONOS zone list). For DynDNS2-only providers:
  `{"ok": null, "message": "Dieser Anbieter kann Zugangsdaten nur mit einer Aktualisierung prüfen."}`. Never changes
  a record and never sets the account to `auth_failed`. One test per account per 10 s (`429`).

| field | rule |
|---|---|
| `name` | 1–60 chars, unique (case-insensitive) |
| `provider` | a known provider id |
| `config.*`, `secrets.*` | as declared in the provider's `account_fields`; unknown keys → `422` |
| `config.server` (`dyndns2`) | `https://` URL; `http://` only to a private address |
| `secrets.url` (`url`) | `https://` URL template with known placeholders only; `http://` only to a private address |

## Entries

### Entry object

```json
{
  "id": 3,
  "hostname": "nas.example.com",
  "account_id": 1,
  "provider": "cloudflare",
  "ip_version": "both",
  "ipv6_mode": "prefix",
  "ipv6_iid": "::211:32ff:fe12:3456",
  "options": { "zone": "", "ttl": 0, "proxied": "keep", "create_missing": false },
  "enabled": true,
  "state": "ok",
  "block_reason": "",
  "target": { "ipv4": "203.0.113.10", "ipv6": "2001:db8:1234:5600:211:32ff:fe12:3456" },
  "last_ipv4": "203.0.113.10",
  "last_ipv6": "2001:db8:1234:5600:211:32ff:fe12:3456",
  "last_update_at": 1764800000000,
  "last_attempt_at": 1764800000000,
  "next_attempt_at": 0,
  "fail_count": 0,
  "last_error": "",
  "created_at": 1764700000000,
  "updated_at": 1764700000000
}
```

- `state`: `pending` (not updated yet) | `ok` | `retrying` (backoff, see `next_attempt_at`) |
  `blocked` (see `block_reason`; needs an edit or a reset) | `disabled`.
- `block_reason`: `badauth`, `nohost`, `notfqdn`, `numhost`, `notyours`, `abuse`, `badagent`, `limit`, `config`.
- `target`: what the entry would be set to right now (empty string if the family is not used or not available).

### Routes

- `GET /api/entries?account_id=&state=` → `[entry, …]`
- `POST /api/entries` → `201 entry` (state `pending`; updated after a short, jittered delay)
- `GET /api/entries/{id}` → entry
- `PUT /api/entries/{id}` → entry. Any change clears `blocked` (except an account-wide `badauth`) and schedules an
  update.
- `DELETE /api/entries/{id}` → `204`. Never deletes the record at the provider.
- `POST /api/entries/{id}/update` → `202 {"queued": true}`: update now even without a change (trigger `manual`).
  `409` while the entry is `blocked` or its account `auth_failed` (use reset), or within 60 s of the previous
  request for this entry.
- `POST /api/entries/{id}/reset` → entry: clears `blocked`, `fail_count` and the backoff, then updates.

| field | rule |
|---|---|
| `hostname` | FQDN, lowercased, 1–253 chars, labels `a-z0-9-` (IDN as punycode `xn--`), at least two labels; unique per provider. DuckDNS: `<name>.duckdns.org` |
| `account_id` | an existing account |
| `ip_version` | `ipv4` \| `ipv6` \| `both`, and only families the provider supports |
| `ipv6_mode` | `host` \| `prefix`, default `host`. Only read with `ipv6`/`both`; with `ipv4` it is optional and ignored, like `ipv6_iid` |
| `ipv6_iid` | required for `prefix`: an IPv6 address whose upper 64 bits are zero (`::211:32ff:fe12:3456`), not `::` |
| `options.*` | as declared in the provider's `entry_fields` |
| `enabled` | bool, default `true` |

## IP detection

### `GET /api/ip`

The `ip` object of `/api/status`, plus the result of each source in the last check:

```json
{
  "ipv4": { "address": "203.0.113.10", "state": "ok", "source": "http:api.ipify.org",
            "sources": [ { "id": "http:api.ipify.org", "address": "203.0.113.10", "code": "ok", "ms": 112 } ] },
  "ipv6": { "address": "2001:db8:1234:5600:be24:11ff:fe00:1", "prefix": "2001:db8:1234:5600::/64",
            "state": "ok", "source": "interface:eth0",
            "sources": [ { "id": "interface:eth0", "address": "2001:db8:1234:5600:be24:11ff:fe00:1", "code": "ok", "ms": 0 } ] }
}
```

Source codes: `ok`, `timeout`, `http_<status>`, `invalid`, `private`, `cgnat`, `wrong_family`, `disagree`, `no_address`.

### `POST /api/ip/detect`

Runs detection now with all configured sources (for diagnosis) and returns the same shape. It does not trigger
updates; the next check does. One call per 10 s (`429`).

### `GET /api/interfaces`

For the settings page and the prefix + IID preview.

```json
{
  "default_ipv6_interface": "eth0",
  "interfaces": [
    { "name": "eth0", "ipv6": [
      { "address": "2001:db8:1234:5600:be24:11ff:fe00:1", "prefix_len": 64, "flags": ["stable"], "usable": true },
      { "address": "2001:db8:1234:5600:9d3a:1c2b:4e5f:6a7b", "prefix_len": 64, "flags": ["temporary"], "usable": false }
    ] }
  ],
  "preview": "2001:db8:1234:5600:211:32ff:fe12:3456"
}
```

`?iid=::211:32ff:fe12:3456` fills `preview` with the address an entry in `prefix` mode would get.

## History

### `GET /api/history?limit=50&before=0&entry_id=&kind=&result=`

Newest first; `before` is an id for paging; `limit` 1–200.

```json
{
  "items": [
    { "id": 812, "at": 1764800000000, "kind": "update", "entry_id": 3, "hostname": "nas.example.com",
      "provider": "cloudflare", "family": "both", "old_ip": "203.0.113.9", "new_ip": "203.0.113.10",
      "trigger": "change", "result": "ok", "code": "good", "message": "Aktualisiert.", "duration_ms": 340 },
    { "id": 811, "at": 1764799990000, "kind": "ip_change", "entry_id": 0, "hostname": "", "provider": "",
      "family": "ipv4", "old_ip": "203.0.113.9", "new_ip": "203.0.113.10", "trigger": "", "result": "ok",
      "code": "", "message": "Neue IPv4-Adresse (von 2 Quellen bestätigt).", "duration_ms": 0 }
  ],
  "next_before": 811
}
```

`kind`: `update` | `ip_change` | `detect_failed`. `result`: `ok` | `error` | `blocked`.

### `DELETE /api/history` → `204`

## Settings

### `GET /api/settings` / `PUT /api/settings`

`PUT` takes a partial object; missing keys stay unchanged.

```json
{
  "check_interval_minutes": 5,
  "force_update_days": 7,
  "max_updates_per_day": 48,
  "dns_verify": false,
  "history_days": 90,
  "ipv4_sources": ["http"],
  "ipv6_sources": ["interface", "http"],
  "ipv4_services": ["https://api.ipify.org", "https://ipv4.icanhazip.com", "https://v4.ident.me",
                    "https://1.1.1.1/cdn-cgi/trace"],
  "ipv6_services": ["https://api6.ipify.org", "https://ipv6.icanhazip.com", "https://v6.ident.me"],
  "ipv6_interface": "",
  "fritzbox": {
    "url": "http://fritz.box:49000",
    "mode": "igd",
    "username": "",
    "password": { "set": false }
  }
}
```

| field | rule |
|---|---|
| `check_interval_minutes` | 1–60 |
| `force_update_days` | 0 (off) – 60 |
| `max_updates_per_day` | 4–288 |
| `dns_verify` | bool |
| `history_days` | 7–365 |
| `ipv4_sources` | non-empty, ordered subset of `http`, `fritzbox` |
| `ipv6_sources` | ordered subset of `interface`, `http`, `fritzbox` (empty = no IPv6) |
| `ipv4_services` / `ipv6_services` | 1–10 `https://` URLs that answer with the plain address (Cloudflare's `cdn-cgi/trace` format is recognised) |
| `ipv6_interface` | empty (interface of the default route) or an existing interface name |
| `fritzbox.url` | `http(s)://` to a private address or `fritz.box` |
| `fritzbox.mode` | `igd` (UPnP, no login) \| `tr064` (needs `username`/`password`) |
| `fritzbox.password` | secret, write-only like account secrets |

### `POST /api/settings/fritzbox/test`

→ `200 {"ok": true, "ipv4": "203.0.113.10", "ipv6_prefix": "2001:db8:1234:5600::/56", "message": ""}` or
`{"ok": false, "message": "Die FRITZ!Box antwortet nicht auf UPnP. Bitte „Statusinformationen über UPnP übertragen“ aktivieren."}`.

## Needed from PK95 Core

- Catalog entry `catalog/dyndns.yaml` (draft in `docs/design.md` §10) and module `dyndns` with the pages overview,
  entries, accounts, history and settings.
- Optional (open point 2 in the design): a Core setting `dyndns_secret_key` that Core generates once (32 random
  bytes, base64) and passes as `PK95DYNDNS_SECRET_KEY`.
