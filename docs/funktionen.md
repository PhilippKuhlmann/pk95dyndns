# PK95 DynDNS – Funktionen im Einzelnen

Ergänzt die Übersicht in der [README](../README.md). Technischer Aufbau: [design.md](design.md), API: [api.md](api.md).

## Anbieter

spDYN/SPDNS (Securepoint), Cloudflare (API-Token), IPv64.net, DuckDNS, deSEC, Hetzner DNS (Cloud-API), IONOS
(Hosting-API), Strato, Dynu, No-IP, all-inkl sowie ein allgemeiner DynDNS2-Anbieter und ein allgemeiner URL-Aufruf
mit Platzhaltern (`{hostname}`, `{ipv4}`, `{ipv6}`, `{username}`, `{password}`). Mehrere Konten und Anbieter
gleichzeitig, je Eintrag wählbar.

Besonderheiten:

- **DuckDNS:** nur Namen unter `.duckdns.org`, IPv4 oder IPv4 und IPv6 (DuckDNS kann die IPv4-Adresse nicht weglassen).
- **IONOS:** eine DynDNS-Konfiguration je API-Schlüssel, also ein Eintrag je Konto.
- **Cloudflare und Hetzner:** fehlende Einträge auf Wunsch anlegen; TTL bei Cloudflare `0` = unverändert,
  `1` = automatisch; „Über Cloudflare leiten“ unverändert, an oder aus.
- **„Verbindung testen“** prüft die Zugangsdaten bei Cloudflare, Hetzner und IONOS ohne Änderung. Reine
  DynDNS2-Anbieter können Zugangsdaten nur mit einer echten Aktualisierung prüfen.

## IPv4 und IPv6

Je Eintrag `ipv4`, `ipv6` oder `both`. IPv6 wahlweise als Adresse des Hosts oder als **Präfix + Interface-ID** für
Geräte hinter dem Router (NAS, Kamera …): Ändert der Provider das Präfix, wandert der Eintrag mit.

## IP-Erkennung

- Ersatzkette aus HTTP-Diensten (über erzwungenes IPv4 bzw. IPv6), der Netzwerkschnittstelle
  (`/proc/net/if_inet6`, ohne temporäre und veraltete Adressen) und der FRITZ!Box (UPnP-IGD ohne Anmeldung oder
  TR-064 mit Anmeldung). Reihenfolge und Dienste sind einstellbar.
- Plausibilitätsprüfung: keine privaten, CGNAT- oder Dokumentationsadressen.
- Eine neue Adresse von einem Webdienst muss eine zweite Quelle bestätigen; antwortet nur eine, muss sie die neue
  Adresse zweimal hintereinander melden.
- CGNAT/DS-Lite wird erkannt und gemeldet; IPv4-Einträge können dann nicht aktualisiert werden.

## Schonend für die Anbieter

- Aktualisierung nur bei Änderung, Auffrischung alle N Tage (Vorgabe 7), kein Update beim Neustart.
- Rückzug bei Fehlern: 1, 2, 5, 10, 30, 60 Minuten. `Retry-After` wird beachtet (höchstens 6 Stunden), bei `911`
  und `dnserr` mindestens 30 Minuten.
- `badauth` hält alle Einträge des Kontos an, `nohost`, `notfqdn`, `!yours`, `abuse` und andere Sperrgründe den
  Eintrag, bis er geändert oder zurückgesetzt wird. `abuse` pausiert das Konto 24 Stunden.
- Tageslimit je Eintrag (Vorgabe 48 in 24 Stunden); darüber wird der Eintrag angehalten.
- Optional: Abgleich mit öffentlichem DNS (1.1.1.1); weicht er mehrfach ab, wird neu gemeldet.

## Verlauf und Benachrichtigungen

- Verlauf aller Erkennungen und Aktualisierungen, 90 Tage (einstellbar 7 bis 365), höchstens 20.000 Zeilen.
- Ereignisse an PK95 Core: neue Adresse, Erkennung fehlgeschlagen, CGNAT, Aktualisierung fehlgeschlagen und wieder
  in Ordnung, Anmeldung abgelehnt, Eintrag angehalten. Jedes Ereignis einmal je Zustandswechsel. Ist Core nicht
  erreichbar, wartet ein Ereignis bis zu einer Stunde.

## Geheimnisse

Passwörter, Tokens und API-Schlüssel liegen AES-256-GCM-verschlüsselt in der Datenbank. Der Schlüssel liegt als
`secret.key` im Datenvolume oder kommt aus `PK95DYNDNS_SECRET_KEY` (base64, 32 Byte). Die API gibt Geheimnisse nie
zurück (nur `{"set": true}`), und weder Protokoll, Verlauf noch Ereignisse enthalten sie. Die Verschlüsselung schützt
eine einzeln weitergegebene Datenbankdatei, nicht das ganze Volume mit Schlüsseldatei.

## Abnahme mit echten Konten

Die Tests laufen gegen nachgebaute Anbieter, nie gegen echte. Diese Punkte sind nach der Dokumentation der Anbieter
umgesetzt, aber noch mit echten Testkonten zu prüfen:

- spDYN: IPv4 und IPv6 gemeinsam in `myip`
- all-inkl: IPv6 über `myip6`
- Hetzner: Aktion `set_records` der RRSet-API
- IPv64: Schlüssel als `Authorization: Bearer`, IPv6 über `ip6`
- IONOS: wie lange eine Update-URL gültig bleibt (bei 401/403/404 legt die App sie einmal neu an)
