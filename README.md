# PK95 DynDNS

Hält die DynDNS-Einträge des Heimnetzes aktuell: Die App ermittelt die öffentliche IPv4-Adresse und die
IPv6-Adressen und meldet Änderungen an den DNS-Anbieter. Sie läuft als App unter
[PK95 Core](https://github.com/PhilippKuhlmann/pk95core) (Modul „DynDNS“) oder eigenständig, dann nur mit API.

- Image: `ghcr.io/philippkuhlmann/pk95-dyndns` (amd64 und arm64)
- API: Port 8470, Beschreibung in [docs/api.md](docs/api.md), Aufbau in [docs/design.md](docs/design.md)
- Netzwerk: `network_mode: host`, damit die App die IPv6-Adressen und das Präfix des Hosts sieht

## Funktionsumfang

- **Anbieter:** spDYN/SPDNS (Securepoint), Cloudflare (API-Token), IPv64.net, DuckDNS, deSEC, Hetzner DNS
  (Cloud-API), IONOS (Hosting-API), Strato, Dynu, No-IP, all-inkl sowie ein allgemeiner DynDNS2-Anbieter und ein
  allgemeiner URL-Aufruf mit Platzhaltern. Mehrere Konten und Anbieter gleichzeitig, je Eintrag wählbar.
- **IPv4 und IPv6** je Eintrag (`ipv4`, `ipv6`, `both`). IPv6 wahlweise als Adresse des Hosts oder als
  **Präfix + Interface-ID** für Geräte hinter dem Router (NAS, Kamera …): Ändert der Anbieter das Präfix, wandert
  der Eintrag mit.
- **IP-Erkennung** mit Ersatzkette: HTTP-Dienste (über erzwungenes IPv4 bzw. IPv6), Netzwerkschnittstelle
  (`/proc/net/if_inet6`, ohne temporäre Adressen) und FRITZ!Box (UPnP-IGD ohne Anmeldung oder TR-064 mit
  Anmeldung). Plausibilitätsprüfung (keine privaten, CGNAT- oder Dokumentationsadressen), eine neue Adresse muss
  von einer zweiten Quelle bestätigt werden. CGNAT/DS-Lite wird erkannt und gemeldet.
- **Schonend für die Anbieter:** Aktualisierung nur bei Änderung, Auffrischung alle N Tage (Vorgabe 7), kein Update
  beim Neustart. Rückzug bei Fehlern (1, 2, 5, 10, 30, 60 Minuten; `Retry-After` wird beachtet, bei `911`
  mindestens 30 Minuten). `badauth` hält alle Einträge des Kontos an, `nohost`/`abuse` den Eintrag, bis er geändert
  oder zurückgesetzt wird. `abuse` pausiert das Konto 24 Stunden. Tageslimit je Eintrag (Vorgabe 48).
- **Optional:** Abgleich mit öffentlichem DNS (1.1.1.1); weicht er mehrfach ab, wird neu gemeldet.
- **Verlauf** aller Erkennungen und Aktualisierungen, 90 Tage.
- **Ereignisse an PK95 Core:** neue Adresse, Erkennung fehlgeschlagen, CGNAT, Aktualisierung fehlgeschlagen und
  wieder in Ordnung, Anmeldung abgelehnt, Eintrag angehalten. Jedes Ereignis einmal je Zustandswechsel.

## Geheimnisse

Passwörter, Tokens und API-Schlüssel liegen AES-256-GCM-verschlüsselt in der Datenbank. Der Schlüssel liegt als
`secret.key` im Datenvolume oder kommt aus `PK95DYNDNS_SECRET_KEY` (base64, 32 Byte). Die API gibt Geheimnisse nie
zurück (nur `{"set": true}`), und weder Protokoll, Verlauf noch Ereignisse enthalten sie. Die Verschlüsselung schützt
eine einzeln weitergegebene Datenbankdatei, nicht das ganze Volume mit Schlüsseldatei.

## Unter PK95 Core

PK95 Core startet den Container aus seinem Katalog (App `dyndns`) und bedient ihn über das Modul „DynDNS“. Core
setzt `PK95_CORE_MODE`, `PK95_CORE_URL` und `PK95_CORE_TOKEN`; mehr ist nicht zu tun.

## Eigenständig

```bash
echo "PK95DYNDNS_TOKEN=$(openssl rand -hex 24)" > .env
docker compose up -d
```

Es gibt keine eigene Oberfläche; Konten und Einträge werden über die API angelegt (`Authorization: Bearer <Token>`),
siehe [docs/api.md](docs/api.md). Ohne Token mit mindestens 32 Zeichen antwortet nur `/core/health`.

| Variable | Vorgabe | Bedeutung |
|---|---|---|
| `PK95DYNDNS_LISTEN` | `0.0.0.0:8470` | Adresse der API |
| `PK95DYNDNS_DATA_DIR` | `/var/lib/pk95dyndns` | Datenbank und `secret.key` |
| `PK95DYNDNS_TOKEN` | – | API-Token (nur eigenständig, mindestens 32 Zeichen) |
| `PK95DYNDNS_SECRET_KEY` | – | Schlüssel für die Geheimnisse statt `secret.key` (base64, 32 Byte) |

## Abnahme mit echten Konten

Die Tests laufen gegen nachgebaute Anbieter, nie gegen echte. Diese Punkte sind nach der Dokumentation der Anbieter
umgesetzt, aber noch mit echten Testkonten zu prüfen:

- spDYN: IPv4 und IPv6 gemeinsam in `myip`
- all-inkl: IPv6 über `myip6`
- Hetzner: Aktion `set_records` der RRSet-API
- IPv64: Schlüssel als `Authorization: Bearer`, IPv6 über `ip6`
- IONOS: wie lange eine Update-URL gültig bleibt (bei 401/403/404 legt die App sie einmal neu an)

## Entwicklung

```bash
go test -race ./...
```

Go 1.26, reines Go ohne cgo (SQLite über `modernc.org/sqlite`). Code und Kommentare auf Englisch, Texte für Nutzer
auf Deutsch. Beispielwerte nur aus `example.com`, `192.0.2.0/24`, `203.0.113.0/24` und `2001:db8::/32`.
Releases: Tag `vX.Y.Z` baut das Image und setzt `latest`.
