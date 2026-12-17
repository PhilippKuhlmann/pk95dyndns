# PK95 DynDNS

Hält die DynDNS-Namen des Heimnetzes aktuell: PK95 DynDNS ermittelt die öffentliche IPv4-Adresse und die
IPv6-Adressen des Anschlusses und meldet jede Änderung an den DNS-Anbieter, für alle, die zu Hause etwas über einen
eigenen Namen erreichbar machen (NAS, VPN, Smart Home).

Teil von PK95 – läuft eigenständig oder unter [PK95 Core](https://github.com/PhilippKuhlmann/pk95core). Mehr auf [pk95.de](https://pk95.de/produkte/dyndns/). Online ausprobieren: [Demo](https://dyndns.demo.pk95.de/) mit Beispieldaten, sie setzt sich jede volle Stunde zurück.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/overview-dark.png">
  <img alt="PK95 DynDNS: Übersicht mit öffentlicher IPv4- und IPv6-Adresse und den letzten Änderungen" src="docs/screenshots/overview-light.png">
</picture>

## Funktionen

- **Viele Anbieter, auch gemischt:** spDYN/SPDNS, Cloudflare, IPv64.net, DuckDNS, deSEC, Hetzner DNS, IONOS,
  Strato, Dynu, No-IP und all-inkl, dazu jeder DynDNS2-kompatible Dienst und ein frei einstellbarer URL-Aufruf.
- **IPv4 und IPv6** je Name. Geräte hinter dem Router (NAS, Kamera) bekommen ihre IPv6-Adresse aus dem
  aktuellen Präfix und ihrer festen Interface-ID: Ändert der Provider das Präfix, ziehen die Namen mit.
- **Verlässliche Adresserkennung** über Webdienste, die Netzwerkschnittstelle und auf Wunsch die FRITZ!Box. Eine
  neue Adresse muss eine zweite Quelle bestätigen; ein Anschluss ohne eigene IPv4-Adresse (CGNAT/DS-Lite) wird
  erkannt und gemeldet.
- **Schonend für die Anbieter:** gemeldet wird nur bei einer Änderung und zur Auffrischung (Vorgabe alle 7 Tage),
  mit Wartezeiten nach Fehlern und einem Tageslimit, damit kein Anbieter das Konto sperrt.
- **Angehalten statt endlos wiederholt:** Abgelehnte Zugangsdaten oder ein unbekannter Name halten die betroffenen
  Einträge an, bis sie korrigiert sind. Mit „Verbindung testen“ lassen sich Zugangsdaten vorher prüfen.
- **Verlauf** jeder Anfrage an einen Anbieter und jedes Adresswechsels, 90 Tage lang.
- **Benachrichtigungen über PK95 Core** bei neuer Adresse, Fehlern, abgelehnter Anmeldung und angehaltenen
  Einträgen, jeweils einmal pro Zustandswechsel.
- **Geheimnisse bleiben geheim:** Passwörter und Tokens liegen verschlüsselt in der Datenbank und erscheinen nie in
  Antworten, Protokollen oder Benachrichtigungen.

Alle Einzelheiten (Quellen, Wartezeiten, Sperrgründe, Verschlüsselung): [docs/funktionen.md](docs/funktionen.md).

## Screenshots

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/entries-dark.png">
  <img alt="PK95 DynDNS: Einträge" src="docs/screenshots/entries-light.png">
</picture>

*Einträge: jeder Name mit Anbieter, Adressen und Status; IPv6 wahlweise als Präfix + Interface-ID.*

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/accounts-dark.png">
  <img alt="PK95 DynDNS: Konten" src="docs/screenshots/accounts-light.png">
</picture>

*Konten: Zugangsdaten je Anbieter, ein Konto versorgt beliebig viele Namen.*

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/history-dark.png">
  <img alt="PK95 DynDNS: Verlauf" src="docs/screenshots/history-light.png">
</picture>

*Verlauf: jede Aktualisierung und jeder Adresswechsel mit Ergebnis und Antwort des Anbieters.*

## Installation über PK95 Core (empfohlen)

1. PK95 Core installieren: ein Befehl auf dem Proxmox-Host, siehe
   [PK95 Core → Installation](https://github.com/PhilippKuhlmann/pk95core#installation).
2. In Core links auf **Apps** gehen, unter **Verfügbar** bei „PK95 DynDNS“ auf **Installieren** klicken.
3. Einrichten unter **PK95 DynDNS** in der Seitenleiste:
   - **Konten** → **Konto anlegen**: Anbieter wählen und die Zugangsdaten eintragen (z. B. Cloudflare-API-Token
     oder DynDNS-Benutzer und -Passwort), dann **Verbindung testen**, wo der Anbieter das anbietet.
   - **Einträge** → **Eintrag anlegen**: den Namen (z. B. `home.example.com`), das Konto und IPv4, IPv6 oder
     beides. Für ein Gerät hinter dem Router „Präfix + Interface-ID“ wählen und die Interface-ID des Geräts
     eintragen (z. B. `::211:32ff:fe12:3456`).
   - Optional **Einstellungen** → **FRITZ!Box**: die FRITZ!Box als Quelle für die IPv4-Adresse und das IPv6-Präfix
     (UPnP ohne Anmeldung oder TR-064 mit Benutzer und Kennwort), danach **Verbindung testen**.

   Die **Übersicht** zeigt danach die erkannten Adressen; **Adressen jetzt ermitteln** prüft sofort.

Core lädt das Image `ghcr.io/philippkuhlmann/pk95-dyndns`, startet den Container im Core-LXC, spricht mit ihm über
die API und zeigt die Seiten der App in der Seitenleiste. Updates laufen unter **Apps** oder automatisch nach der
Update-Regel. PK95 DynDNS läuft mit Host-Netzwerk (`network_mode: host`), damit es die IPv6-Adressen und das Präfix
des LXC sieht: Für IPv6-Namen braucht der Core-LXC also eine öffentliche IPv6-Adresse vom Router (SLAAC). Die API
belegt Port 8470 im LXC; eine eigene IP-Adresse oder eingehende Freigaben braucht die App nicht, nur ausgehendes
HTTPS zu den Anbietern.

## Eigenständig installieren (ohne Core)

Ohne Core arbeitet die App genauso (Erkennung, Aktualisierung, Verlauf). Bedient wird sie dann über ihre HTTP-API,
beschrieben in [docs/api.md](docs/api.md), oder über die eigene Oberfläche, sobald ein Passwort gesetzt ist (siehe
[Eigenständig mit Oberfläche](#eigenständig-mit-oberfläche)). Benachrichtigungen landen nur im Protokoll des
Containers.

**Voraussetzungen**

- Linux (amd64 oder arm64) mit Docker und Docker Compose. Host-Netzwerk funktioniert nur unter Linux, nicht mit
  Docker Desktop.
- Host-Netzwerk (`network_mode: host`), damit die App die IPv6-Adressen des Hosts sieht; für IPv6-Namen also eine
  öffentliche IPv6-Adresse auf dem Host.
- Port 8470 auf dem Host frei (im Beispiel nur auf `127.0.0.1`). Keine eingehenden Freigaben, nur ausgehendes HTTPS.

**compose.yaml**

```yaml
services:
  dyndns:
    image: ghcr.io/philippkuhlmann/pk95-dyndns:1.0.0
    container_name: pk95-dyndns
    restart: unless-stopped
    # Host network: no "ports:" needed, the API listens directly on the host.
    network_mode: host
    environment:
      # 127.0.0.1 = API only from this host; 0.0.0.0:8470 for the LAN (plain HTTP, token in clear).
      PK95DYNDNS_LISTEN: 127.0.0.1:8470
      # At least 32 characters; without it only /core/health answers.
      PK95DYNDNS_TOKEN: ${PK95DYNDNS_TOKEN:?PK95DYNDNS_TOKEN in .env setzen (mindestens 32 Zeichen)}
      TZ: Europe/Berlin
    volumes:
      - pk95dyndns_data:/var/lib/pk95dyndns

volumes:
  pk95dyndns_data:
    name: pk95dyndns_data
```

**Erster Start**

```bash
echo "PK95DYNDNS_TOKEN=$(openssl rand -hex 24)" > .env
docker compose up -d
curl -s http://127.0.0.1:8470/core/health
```

Der Token aus `.env` ist der Zugang zur API (`Authorization: Bearer <Token>`). Ein Konto und einen Eintrag anlegen,
dann den Stand abfragen:

```bash
TOKEN=$(sed -n 's/^PK95DYNDNS_TOKEN=//p' .env)
API=http://127.0.0.1:8470/api
curl -s -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"name":"Cloudflare","provider":"cloudflare","secrets":{"token":"<API-Token>"}}' $API/accounts
curl -s -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"hostname":"home.example.com","account_id":1,"ip_version":"both"}' $API/entries
curl -s -H "Authorization: Bearer $TOKEN" $API/status
```

Welche Felder jeder Anbieter braucht, liefert `GET /api/providers`.

**Daten:** Datenbank (`pk95dyndns.db`) und der Schlüssel für die gespeicherten Zugangsdaten (`secret.key`) liegen im
Volume `pk95dyndns_data` unter `/var/lib/pk95dyndns`. Beide gehören zusammen: Ohne `secret.key` sind die
Zugangsdaten nicht mehr lesbar und müssen neu eingegeben werden.

**Update:** in `compose.yaml` die neue Version eintragen (Tags `vX.Y.Z` auf GitHub), dann

```bash
docker compose pull && docker compose up -d
```

**Sicherung:** kurz anhalten und das Volume als Archiv sichern:

```bash
docker compose stop
docker run --rm -v pk95dyndns_data:/data -v "$PWD":/backup debian:trixie-slim \
  tar czf /backup/pk95dyndns-backup.tar.gz -C /data .
docker compose start
```

## Eigenständig mit Oberfläche

Mit `PK95_UI_PASSWORD` (oder `PK95_UI_PASSWORD_HASH`) bringt PK95 DynDNS eigene Seiten im Design von PK95 Core mit:
Übersicht, Einträge, Konten, Verlauf und Einstellungen wie in Core, hell und dunkel, vom Telefon bis zum Desktop. Die
Anmeldung gilt für einen Benutzer (Vorgabe `admin`); nach 8 Fehlversuchen in 10 Minuten wartet sie. Zugangsdaten der
Anbieter lassen sich nur setzen, nie anzeigen. Ohne diese Variablen gibt es keine Seiten, auch nicht unter Core, und
die API bleibt, wie sie ist.

Die Anmeldung ist die von PK95 Core: Benutzername, Passwort, **Angemeldet bleiben** (die Sitzung hält dann 30 Tage,
auch über einen Neustart oder ein Update; sonst endet sie mit dem Browser) und darunter **Mit Passkey anmelden**. Passkeys legst du im
Benutzermenü unter **Passkeys** (`/account`) an und entfernst sie dort; dafür fragt die Seite zur Sicherheit dein
Passwort ab, wenn du es nicht in den letzten 15 Minuten eingegeben hast. Passkeys brauchen die HTTPS-Adresse der
Oberfläche in `PK95_UI_URL` (z. B. `https://dyndns.example.com`); ohne sie bleiben sie aus und die Seite sagt das.
Sie gelten nur für genau diese Adresse.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/login-dark.png">
  <img alt="PK95 DynDNS eigenständig: Anmeldung mit Angemeldet bleiben und Mit Passkey anmelden, daneben der Weg einer neuen Adresse zum DNS-Anbieter" src="docs/screenshots/login-light.png">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/account-dark.png">
  <img alt="PK95 DynDNS eigenständig: Passkeys mit Liste, Anbieter und letzter Nutzung" src="docs/screenshots/account-light.png">
</picture>

*Anmeldung und Passkeys: wie in PK95 Core.*

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/standalone-dark.png">
  <img alt="PK95 DynDNS eigenständig: Übersicht mit Anmeldung, Seitenleiste und den erkannten Adressen" src="docs/screenshots/standalone-light.png">
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/standalone-entries-dark.png">
  <img alt="PK95 DynDNS eigenständig: Einträge mit Anbieter, Adressen und Stand" src="docs/screenshots/standalone-entries-light.png">
</picture>

*Einträge: jeder DNS-Name mit Anbieter, IPv4, IPv6 und Stand, auch mit Fehler und nächstem Versuch.*

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/standalone-history-dark.png">
  <img alt="PK95 DynDNS eigenständig: Verlauf mit Adresswechseln und Aktualisierungen" src="docs/screenshots/standalone-history-light.png">
</picture>

*Verlauf: jede erkannte Adressänderung und jede Anfrage an einen Anbieter mit Ergebnis.*

**Erster Start mit `docker run`** (Passwort in `.env`, nicht in der Shell-Historie):

```bash
echo "PK95_UI_PASSWORD=$(openssl rand -base64 18)" > .env
docker run -d --name pk95-dyndns --restart unless-stopped --network host --env-file .env \
  -e PK95DYNDNS_LISTEN=0.0.0.0:8470 -e TZ=Europe/Berlin \
  -v pk95dyndns_data:/var/lib/pk95dyndns ghcr.io/philippkuhlmann/pk95-dyndns:1.6.0
cat .env
```

Danach `http://<Host>:8470` öffnen und mit `admin` und dem Passwort aus `.env` anmelden.

**Oder mit `compose.yaml`:**

```yaml
services:
  dyndns:
    image: ghcr.io/philippkuhlmann/pk95-dyndns:1.6.0
    container_name: pk95-dyndns
    restart: unless-stopped
    network_mode: host
    environment:
      # 0.0.0.0 = interface in the LAN; behind an HTTPS proxy 127.0.0.1:8470 is enough.
      PK95DYNDNS_LISTEN: 0.0.0.0:8470
      PK95_UI_USER: admin
      PK95_UI_PASSWORD: ${PK95_UI_PASSWORD:?PK95_UI_PASSWORD in .env setzen}
      # Instead of the password: a bcrypt hash, with every $ written as $$.
      # PK95_UI_PASSWORD_HASH: $$2y$$10$$...
      # The HTTPS address of the interface (behind the proxy): turns on passkeys.
      # PK95_UI_URL: https://dyndns.example.com
      # Optional, only for scripts against /api/: at least 32 characters.
      # PK95DYNDNS_TOKEN: ${PK95DYNDNS_TOKEN}
      TZ: Europe/Berlin
    volumes:
      - pk95dyndns_data:/var/lib/pk95dyndns

volumes:
  pk95dyndns_data:
    name: pk95dyndns_data
```

Einen bcrypt-Hash statt des Passworts erzeugt z. B.
`docker run --rm httpd:2.4-alpine htpasswd -nbB admin '<Passwort>' | cut -d: -f2`.

Die Oberfläche spricht schlichtes HTTP. Im LAN reicht das; von außen gehört ein Reverse-Proxy mit HTTPS davor (er
setzt `X-Forwarded-Proto: https`, dann ist das Sitzungs-Cookie `Secure`); erst mit dieser Adresse in `PK95_UI_URL`
gibt es Passkeys. Der API-Token ist für die Oberfläche nicht
nötig und erreicht den Browser nie; mit Token bleibt `/api/` für Skripte offen wie bisher.

## Demo

Zum Ausprobieren ohne Router, Anbieter und Zugangsdaten:

```bash
docker run --rm -p 8470:8470 -e PK95_DEMO=1 ghcr.io/philippkuhlmann/pk95-dyndns:1.6.0
```

Dann `http://localhost:8470` öffnen und mit Benutzer `demo`, Passwort `pk95-demo-2026` anmelden (die
Anmeldeseite zeigt beides). Die Demo zeigt das Büro der Muster GmbH wie die Demo von PK95 Core: öffentliche IPv4
`198.51.100.24`, IPv6 aus `2001:db8:4711::/48`, Namen bei Cloudflare, deSEC und DuckDNS und den Verlauf seit der
Einrichtung vor 47 Tagen, alle Zeiten relativ zum Start.

- **Nur lesen.** Ansehen, filtern, blättern und Formulare öffnen geht wie sonst; Anlegen, Speichern, Löschen,
  „Jetzt aktualisieren“ und Passkeys antworten „In der Demo nicht möglich.“. Besucher ändern nichts, auch nicht
  über die API. Erlaubt sind nur An- und Abmelden und die Tests, die nichts speichern: „Adressen jetzt ermitteln“,
  Zugangsdaten eines Kontos und die FRITZ!Box testen. Die Sperre nach Fehlversuchen bei der Anmeldung bleibt an.
- **Nichts ist echt, nichts geht nach außen.** Oberfläche, API und Prüfungen laufen gegen Nachbildungen:
  IP-Dienste, FRITZ!Box und Anbieter antworten in der App, DNS-Prüfungen bleiben in der App. Jede andere
  Verbindung nach außen wird verweigert.
- **Bei jedem Start frisch**, in einem temporären Verzeichnis, nie im Datenvolume.
- Unter PK95 Core hat `PK95_DEMO` keine Wirkung.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/demo-dark.png">
  <img alt="PK95 DynDNS im Demo-Modus: Übersicht mit Demo-Hinweis und Beispieldaten" src="docs/screenshots/demo-light.png">
</picture>

## Konfiguration

| Variable | Vorgabe | Bedeutung |
|---|---|---|
| `PK95DYNDNS_LISTEN` | `0.0.0.0:8470` | Adresse und Port der API |
| `PK95DYNDNS_TOKEN` | – | API-Token ohne Core, mindestens 32 Zeichen |
| `PK95DYNDNS_DATA_DIR` | `/var/lib/pk95dyndns` | Datenbank, `secret.key` und gemerkte Anmeldungen (`ui-sessions.json`) |
| `PK95DYNDNS_SECRET_KEY` | – | Schlüssel für die Zugangsdaten statt `secret.key` (base64, 32 Byte) |
| `PK95_UI_PASSWORD` | – | Schaltet die eigene Oberfläche ein: Passwort für die Anmeldung |
| `PK95_UI_PASSWORD_HASH` | – | Statt des Passworts sein bcrypt-Hash (`$2y$…`) |
| `PK95_UI_USER` | `admin` | Benutzername für die Anmeldung |
| `PK95_UI_URL` | – | HTTPS-Adresse der Oberfläche, z. B. `https://dyndns.example.com`; schaltet Passkeys ein |
| `PK95_TRUSTED_PROXIES` | – | Reverse-Proxys vor der Oberfläche, deren `X-Forwarded-For` als Besucheradresse gilt: IPs oder CIDRs mit Komma, z. B. `192.0.2.10`. Ohne Angabe sperren Fehlversuche bei der Anmeldung hinter einem Proxy alle Besucher |
| `PK95_DEMO` | – | `1` (oder `true`, `yes`, `on`): Demo-Modus mit Beispieldaten, nur lesend, ohne Verbindungen nach außen (siehe [Demo](#demo)) |
| `TZ` | – | Zeitzone für das Protokoll |

Unter Core setzt Core selbst `PK95_CORE_MODE`, `PK95_CORE_URL` und `PK95_CORE_TOKEN`; dann gilt der Core-Token und
`PK95DYNDNS_TOKEN` wird nicht gebraucht. Alle übrigen Einstellungen (Prüfintervall, Quellen, FRITZ!Box) stehen in der
App selbst: in Core unter **Einstellungen**, ohne Core über `GET`/`PUT /api/settings`.

## Entwicklung

```bash
go test -race ./...
go build -o pk95dyndns .
docker build --build-arg VERSION=1.0.0 -t pk95-dyndns .
```

Go 1.26, reines Go ohne cgo (SQLite über `modernc.org/sqlite`). Code und Kommentare auf Englisch, Texte für Nutzer
auf Deutsch, Beispielwerte nur aus `example.com`, `192.0.2.0/24`, `203.0.113.0/24` und `2001:db8::/32`. Die Tests
laufen gegen nachgebaute Anbieter, nie gegen echte. Ein Tag `vX.Y.Z` baut das Image und setzt `latest`.
Aufbau und Entscheidungen: [docs/design.md](docs/design.md), API: [docs/api.md](docs/api.md), noch offene Abnahme
mit echten Konten: [docs/funktionen.md](docs/funktionen.md#abnahme-mit-echten-konten).

Die Oberfläche nutzt das UI-Kit aus PK95 Core: `internal/ui/web/ui/` ist eine unveränderte Kopie von `ui-kit/dist`
(derzeit v1.42.1, von den Grafiken der Anmeldeseite in `plans/` nur die von DynDNS), eingebettet per `go:embed`. Aktualisieren:

```bash
rm -rf internal/ui/web/ui && mkdir internal/ui/web/ui
git -C ~/code/PK95Core archive v1.42.1 ui-kit/dist ':!ui-kit/dist/plans' | tar -x --strip-components=2 -C internal/ui/web/ui
git -C ~/code/PK95Core archive v1.42.1 ui-kit/dist/plans/dyndns.svg ui-kit/dist/plans/dyndns-dark.svg | tar -x --strip-components=2 -C internal/ui/web/ui
```

## Lizenz

PK95 DynDNS ist freie Software unter der [GNU Affero General Public License, Version 3](LICENSE)
(AGPL-3.0-only), Copyright © 2026 Philipp Kuhlmann. Du darfst es nutzen, ändern und weitergeben. Gibst du es weiter
oder bietest du eine geänderte Version über ein Netzwerk an, gehört der Quellcode unter derselben Lizenz dazu.
Mitgelieferte Bibliotheken, Schriften und Daten behalten ihre eigenen Lizenzen.
