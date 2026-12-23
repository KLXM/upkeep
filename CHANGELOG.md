# Changelog

## 3.8.0 (2026-12-24)

Fasst 3.8.0-beta1 bis 3.8.0-beta3 zusammen.

### Neu
- **Wartung je Domain** (YRewrite): Auswahl „Alle Domains“ (Standard) oder einzelne Domains. Je Domain lassen sich Texte, Gestaltung, Antwort an Suchmaschinen und Passwort abweichend einstellen.
- **Wartungsseite:** Vorschau aus dem Backend, Countdown bis zum geplanten Ende, Logo, Farben, Hintergrundbild und Kontakt für Besucher.
- **Erreichbare Seiten:** Artikel wie Impressum und Datenschutz bleiben während der Wartung erreichbar und werden auf der Wartungsseite verlinkt. Dazu kommen freie Pfade wie `/media/`.
- **Backend-Wartung:** Zeitplan, eigener Text der Sperrseite und ein roter, schließbarer Hinweisbalken für alle Benutzer.
- **Hinweis für Freigeschaltete:** Wer trotz Wartung auf die Website kommt, sieht einen schließbaren Hinweis.
- **Umgehungs-Link je Domain** mit Kopier-Knopf.
- **Konsole:** `upkeep:mode status`, `upkeep:mode domains all|a.de,b.de`, `--from`/`--until` auch fürs Backend. `off` verwirft auch einen geplanten Beginn.
- **CSP:** Hinweis zu `'strict-dynamic'`, Doku zu `Csp::allow()` und Consent Kit.

### Geändert
- **Alles zur Wartung im Reiter Wartung**, jetzt direkt vor *Einstellungen*: Status, Domains, Zeitplan, Wartungsseite, Zugang. Unter *Einstellungen* gibt es keinen Abschnitt „Wartung“ mehr.
- **Wartung als Funktion abschaltbar** (Einstellungen > Allgemein > Funktionen). Ist sie aus, ist der Reiter weg und nichts wird gesperrt.
- Schutz (IPS): Deutlicher Hinweis auf allen Schutz-Seiten, wenn der Schutz aus ist oder nur beobachtet.
- **2factor_auth wird nicht unterstützt** (`conflicts`). Für eine sichere Anmeldung die Passkeys des REDAXO-Kerns verwenden.

### Behoben
- **Website-Wartung mit YRewrite sperrte nichts**, solange keine Domain gewählt war (#95).
- Umbenannte Domains behalten ihre Auswahl.
- Schutz (IPS): „Nur beobachten“ wendet auch bestehende Sperren nicht mehr an.
- Schutz (IPS): Sperrliste, Positivliste und Muster bleiben sichtbar, wenn der Schutz aus ist.

### Update
- Gesperrte Domains bleiben gesperrt. Nur eine Website-Wartung, die bisher nichts gesperrt hat (an oder geplant, aber keine Domain gewählt), wird ausgeschaltet bzw. verworfen. Ein Eintrag im System-Log nennt den Grund.
- Ist 2factor_auth installiert, verhindert der Konflikt das Update.

### Rückwärtskompatibel
Ja, außer mit 2factor_auth. Einstellungen, API und Konsole bleiben kompatibel. Der alte Link auf *Einstellungen > Wartung* führt zu *Wartung > Zugang*.

## 3.8.0-beta3 (2026-12-24)

### Behoben
- Wartung: **Die Website-Wartung sperrt mit YRewrite jetzt immer.** Bisher blieb die Website erreichbar, wenn die Wartung eingeschaltet, aber weder „Alle Domains sperren“ noch eine einzelne Domain gewählt war (#95). Jetzt gilt: Ohne Auswahl, bei nur einer Domain oder wenn alle gewählt sind, gilt die Wartung für alle Domains.

### Geändert
- **Wartung: alles im Reiter Wartung.** Die Einstellungen der Wartung stehen nicht mehr unter *Einstellungen*, sondern im Reiter *Wartung*, aufgeteilt in *Status*, *Domains*, *Zeitplan*, *Wartungsseite* (Texte, Gestaltung, Antwort an Suchmaschinen, Text der Backend-Meldung; nur Admins) und *Zugang* (angemeldete Benutzer, IPs, Passwort, Umgehungs-Link mit Link je Domain, erreichbare Seiten). Der alte Link auf *Einstellungen > Wartung* führt zu *Wartung > Zugang*.
- **Wartung als Funktion abschaltbar** (Einstellungen > Allgemein > Funktionen, Standard an). Ausgeschaltet verschwindet der Reiter Wartung (bis auf *Weiterleitungen*, falls eingeschaltet) und es wird nichts gesperrt, auch nicht über Zeitplan, Konsole oder API.
- **Wartung > Domains: Einstellungen je Domain.** Bei mehreren Domains hat jede Domain eine Karte. Texte, Gestaltung, Antwort an Suchmaschinen (Statuscode, „Erneut versuchen nach“, stiller Modus) und Passwort lassen sich je Domain mit dem Schalter „Eigene Einstellungen“ abweichend einstellen; sonst gilt, was für alle Domains eingestellt ist. Gespeichert in `maintenance_domains` nach YRewrite-ID.
- Wartung: **Seitenleiste wie bei den Einstellungen** mit den Abschnitten *Status*, *Domains*, *Zeitplan*, *Zugang* und *Weiterleitungen*. Jeder Eintrag zeigt seinen Stand, z. B. „Website gesperrt“, „alle 2 Domains“ oder „ab 24.12. 22:00“.
- Wartung > Domains: Auswahl **„Alle Domains“ (Standard)** oder **„Nur ausgewählte Domains“** mit Häkchen. Bei nur einer Domain gibt es nichts auszuwählen, die Seite sagt das. Wer „Nur ausgewählte“ ohne Häkchen speichert, bekommt einen Hinweis; es gelten dann alle Domains.
- Wartung > Status: Bei mehreren Domains steht am Schalter *Website*, wofür er gilt („Gilt für: alle 2 Domains“).
- Zeitplan und Zugang (bisher unten auf der Status-Seite) sind eigene Abschnitte.
- **2factor_auth wird nicht unterstützt** (`conflicts` in der package.yml). Für eine sichere Anmeldung die Passkeys des REDAXO-Kerns verwenden.

### Neu
- Wartung: **Zeitplan auch für das Backend.** Unter *Wartung > Zeitplan* lässt sich neben der Website auch das Backend zu einem Zeitpunkt sperren und wieder freigeben (nur Admins). Konsole: `upkeep:mode backend on --from … --until …`; API: `set_backend` mit `until`, der Status liefert `backend_start_at` und `backend_end_at`.
- Wartung: **Text der Backend-Meldung pflegbar** (*Wartung > Wartungsseite > Backend-Meldung*). Redakteure sehen ihn auf der Sperrseite, dazu das geplante Ende.
- Wartung: **Hinweisbalken im Backend, schließbar.** Eine geplante Backend-Wartung kündigt ein Balken für alle Benutzer an, mit Zeitraum und Text der Backend-Meldung. Admins sehen während einer Backend-Sperre einen Hinweis darauf. Geschlossen bleibt der Balken für die Sitzung des Browsers; ändert sich der Inhalt, erscheint er wieder.
- Wartung: **Umgehungs-Link je Domain.** Die Freischaltung gilt je Domain. *Wartung > Zugang* und die Einstellungen zeigen deshalb für jede Domain den passenden Link mit Kopier-Knopf; bisher gab es nur den Link der Hauptdomain.
- Wartung: **Wartungsseite ansehen.** Ein Knopf unter *Wartung > Status* zeigt die Wartungsseite so, wie Besucher sie sehen, mit einem Vorschau-Hinweis. Die Wartung muss dafür nicht eingeschaltet sein.
- Wartung: **Hinweis für Freigeschaltete.** Wer trotz Website-Wartung auf die Website kommt (Anmeldung, IP, Passwort, Link), sieht unten links einen schließbaren Hinweis, dass Besucher die Wartungsseite sehen. Abschaltbar in den Einstellungen.
- Wartung: **Umbenannte Domains behalten ihre Auswahl.** Wird eine Domain in YRewrite umbenannt, übernimmt upkeep die Auswahl unter *Wartung > Domains* auf den neuen Namen.
- Konsole: `upkeep:mode status` zeigt Stand, Zeitplan und Domains; `upkeep:mode domains all` bzw. `upkeep:mode domains a.de,b.de` legt fest, für welche Domains die Website-Wartung gilt. `upkeep:mode backend|frontend off` verwirft auch einen geplanten Beginn.
- Wartung: **Erreichbare Seiten.** Unter *Wartung > Zugang > Erreichbare Seiten* lassen sich Artikel aus der Struktur wählen (z. B. Impressum und Datenschutz), die während der Wartung erreichbar bleiben; die Wartungsseite verlinkt sie (nur die der aktuellen Domain). Dazu freie Pfade, etwa `/media/` für Bilder über den Media Manager. Der Extension Point `UPKEEP_ALLOWED_PATHS` gilt weiter.
- Wartungsseite: **Countdown** bis zum geplanten Ende (abschaltbar).
- Wartungsseite: **Gestaltung im Backend:** Logo, Akzentfarbe, Hintergrundfarbe und Hintergrundbild aus dem Medienpool, ohne das Fragment zu überschreiben.
- Wartungsseite: **Kontakt für Besucher**; E-Mail-Adressen und Telefonnummern werden verlinkt.

### Update
- War die Website-Wartung eingeschaltet, aber wegen fehlender Domain-Auswahl wirkungslos, schaltet das Update sie aus. Die Website bleibt damit so erreichbar wie vorher, statt nach dem Update unerwartet gesperrt zu sein. Ein Eintrag im System-Log nennt den Grund.

### Rückwärtskompatibel
Ja, außer bei Installationen mit 2factor_auth (siehe oben). Einstellungen (`all_domains_locked`, `domain_status`), API und Konsole bleiben kompatibel. Die Adresse `upkeep/maintenance/domains` gilt weiter.

## 3.8.0-beta2 (2026-12-09)

### Behoben
- Schutz (IPS): **„Nur beobachten“ wendet auch bestehende Sperren nicht mehr an.** Bisher wurden nur neue Sperren unterdrückt; Adressen, die schon auf der Sperrliste standen, sahen weiter die Sperrseite. Der Guard für Fremdsoftware verhielt sich bereits richtig.
- Schutz (IPS): **Sperrliste, Positivliste und Muster bleiben sichtbar, wenn der Schutz ausgeschaltet ist.** Bisher waren sie dann ausgeblendet – gerade nach einer Fehlsperre ließ sich so nicht prüfen, wer gesperrt war, oder vor dem Wiedereinschalten eine Adresse freigeben. Auch der Link „Anzeigen“ der Kachel *Gesperrte IPs* führte ins Leere.

### Geändert
- Schutz (IPS): Ist der Schutz aus oder auf „Nur beobachten“, steht auf allen Schutz-Seiten (Ereignisse, Statistik, Sperrliste, Positivliste, Muster) ein deutlicher Hinweis; das Kennzeichen „Schutz ausgeschaltet“ ist rot statt grau.

### Rückwärtskompatibel
Ja. Keine Änderung an Einstellungen oder Datenbank.

## 3.8.0-beta1 (2026-12-06)

### Neu
- Content Security Policy: **Hinweis zu `'strict-dynamic'`** unter der Richtlinie. Steht `'strict-dynamic'` in `script-src`, ignorieren Browser dort Hosts und `'self'` – jedes `<script>` braucht dann die Nonce. Ist die Nonce ausgeschaltet, warnt upkeep, weil beim Durchsetzen sonst jedes Skript blockiert würde.
- Doku: Quellen von AddOns (`Csp::allow()`), Zusammenspiel mit **Consent Kit** ab 1.17.0 (meldet die Hosts seiner aktiven Dienste selbst an) und Einsatz von `'strict-dynamic'` für Tag Manager.

### Rückwärtskompatibel
Ja. Keine Änderung an Richtlinie, Einstellungen oder Datenbank.

## 3.7.0 (2026-12-06)

### Neu
- Content Security Policy: **Nonce der Anfrage** (`rex_response::getNonce()`, wie im REDAXO-Kern) in `script-src` und – wenn Inline-Stile nicht erlaubt sind – in `style-src`. Inline-Skripte und -Stile mit `nonce="…"` (Kern, AddOns, Templates) laufen damit auch beim *Durchsetzen*; Inline-Code ohne Nonce bleibt gesperrt. Wo `'unsafe-inline'` steht (Backend, Inline-Stile an), wird keine Nonce ergänzt, weil Browser `'unsafe-inline'` neben einer Nonce ignorieren. Schalter *Nonce für Skripte und Stile* (Standard an; bei einem Ganzseiten-Cache ausschalten). Die Anzeige der Richtlinie zeigt `'nonce-…'`.
- Schutz (IPS): **Freundliche Antwort auf die Suche nach anderen CMS** (optional, Einstellungen > Schutz (IPS) > *Suche nach anderen CMS*). Wer `/wp-admin`, `/wp-login.php`, `/typo3/`, `/administrator/` oder `/user/login` aufruft, bekommt statt der Fehlerseite eine kleine, animierte Seite: „Sie suchen WordPress? Da müssen wir Sie enttäuschen.“ – ohne zu verraten, welches System die Website verwendet. Status 404, keine Skripte, Deutsch/Englisch nach Browser. Wiederholte Versuche sperren wie gewohnt. Vorschau unter Werkzeuge. Standardmäßig aus.

### Geändert
- Schutz (IPS): **Schweregrade nach der Wirkung auf REDAXO.** Die Suche nach Pfaden anderer CMS (WordPress, TYPO3, Joomla, Drupal – z. B. `/wp-admin/`, `/wp-login.php`, `/wp-config.php`, `/typo3/`, `/configuration.php`) richtet auf REDAXO nichts an und ist jetzt „mittel“ statt „hoch“: protokollieren, Sperre ab drei Treffern in 24 Stunden. Aufrufe von `config.php`, `settings.php`, `config.inc.php` und `local.xml` sind „hoch“ (1 Stunde) statt „kritisch“ (24 Stunden, bei Wiederholung dauerhaft), `xmlrpc.php` ebenfalls „hoch“ statt „kritisch“. Kritisch bleiben `.env`, `.git`, YAML-Konfigurationen, Shells, SQL-Injection und Codeausführung. Angepasst werden nur Muster, die Sie nicht geändert haben.
- Schutz (IPS): Das allgemeine Muster „Script-Datei-Endungen“ (`.php` usw.) gilt nur noch, wenn kein bestimmteres Muster trifft – `/wp-login.php` wird nach der WordPress-Regel bewertet.
- Schutz (IPS): Bindet eine Seite der Website selbst eine Datei unter einem Pfad eines anderen CMS ein (z. B. altes Bild unter `/wp-content/uploads/`), wird das nur protokolliert (niedrig) und nicht als Verstoß gezählt.
- Der Hinweis „upkeep wurde auf Version 3 aktualisiert“ (Wartungspasswort verschlüsselt, Umgehungs-Link mit geheimem Wert, Rechte übertragen) erscheint nicht mehr in der Übersicht; vorhandene Hinweise werden beim Update entfernt. Die Hinweise zum Update von 2.x stehen weiter in der README.

## 3.6.2 (2026-12-05)

### Behoben
- Einstellungen: Der Hinweis auf einen unbekannten Proxy erschien auch, wenn ein Webserver-Proxy davor (z. B. nginx vor Apache unter Plesk) `X-Forwarded-For` mit derselben Adresse wie `REMOTE_ADDR` setzt. Dann ist die Besucher-IP bereits richtig – kein Hinweis mehr. Die Ermittlung der Besucher-IP selbst ist unverändert.

## 3.6.1 (2026-12-05)

### Behoben
- Content Security Policy: Knöpfe unter den Ergebnissen (Aktualisieren, Scan beenden, Liste leeren) stehen in einer Reihe.

## 3.6.0 (2026-12-05)

### Content Security Policy
- Neu: **Schutz > Content Security Policy** (nur Admins) für Website und Backend, je Aus / Nur melden / Durchsetzen. Website: Grundrichtlinie nur eigener Server ohne Inline-Skripte, Inline-Stile per Schalter, zusätzliche Quellen, optional weitere Sicherheits-Header (nosniff, Referrer-Policy, Permissions-Policy). Standardmäßig aus.
- Neu: **Scanner** im Backend. Lädt die Seiten der Sitemap im Browser des Admins mit Testrichtlinie (Report-Only, nur für diesen Browser, 2 Stunden), fasst Verstöße mit Vorschlag zusammen (*Erlauben*, Inline-Code auslagern, Inline-Stile erlauben, ignorieren) und zeigt unter „Braucht Ihre Hilfe“, was er nicht selbst prüfen kann – Videos/Einwilligung/Einbettungen nach Klick, Formulare, Anmeldung, Seiten ohne Richtlinie, andere Domains – mit Knopf zum Öffnen und Bedienen.
- Neu: Verstöße aus dem Betrieb (Endpunkt `upkeep_csp_report`, begrenzt und entdoppelt), getrennt für Website und Backend.
- Backend-CSP: Richtlinie unverändert aus 2.x, der Schalter in den Empfehlungen entspricht *Durchsetzen*. Neu sind *Nur melden* und zusätzliche Quellen – z. B. für AddOns, die Skripte oder Daten von fremden Servern laden.
- API für AddOns: `Csp::allow($direktive, $quelle, $addon, $bereich)`, `Csp::skip()`, Extension Point `UPKEEP_CSP_POLICY`.
- Empfehlungen werten auch die Website-CSP.

## 3.5.0 (2026-12-05)

### Schutz (IPS)
- Neu: **Guard für externe Anwendungen.** Software außerhalb von REDAXO im selben Webroot (z. B. Forum, Statistik) kann den Schutz von upkeep nutzen, ohne REDAXO zu booten und ohne Datenbankzugang. Gesperrte Adressen bekommen dort die Sperrseite (403), die echte Besucher-IP hinter CDN/Proxy steht mit derselben Logik wie in REDAXO zur Verfügung, und gemeldete Fehlversuche (`Guard::fail()`) bzw. Ereignisse (`Guard::report()`) führen zur Sperre. Ereignisse und Sperren übernimmt upkeep ins Protokoll und in die Sperrliste. Einstellungen > Schutz (IPS) > Externe Anwendungen; standardmäßig aus.
- Fertige Einbindung für Flarum 2 über `flarum/extend.php`: Sperre in Forum, API und Admin, echte Besucher-IP für Beiträge und Zugangs-Token, abgewiesene Anmeldungen, Registrierungen und Passwort-Anfragen zählen als Fehlversuch.
- Konsole: `upkeep:guard:sync`. Der Cronjob „IPS-Bereinigung“ gleicht den Guard ebenfalls ab.
- Ohne eingeschalteten Guard ändert sich nichts.

## 3.4.0 (2026-12-03)

### Formularschutz
- Neu: Schutz auch für eigene Formulare ohne YForm – `FormProtection::fields($formName)` gibt die unsichtbaren Schutzfelder aus, `FormProtection::check($formName, $texte)` prüft die Einsendung mit denselben Prüfungen (Honeypot, Zeitsiegel, Proof-of-Work, Interaktion, Bot-/KI-Erkennung, Inhalt, Rate-Limit). Abgewiesene Einsendungen werden protokolliert und ggf. dem IPS gemeldet. Erster Nutzer: Anfrageformular von KLXM Restricted.

## 3.3.2 (2026-12-03)

### Behoben
- Ein durch das Update ohne Browser-Anfrage automatisch in die IPS-Positivliste eingetragenes `0.0.0.0` (bzw. `::`) wird beim Update entfernt. Von Hand angelegte Einträge bleiben unberührt.

## 3.3.1 (2026-12-03)

### Behoben
- Ein Update ohne Browser-Anfrage (Konsole, Installer per CLI) trug bei leerer Liste der erlaubten IPs `0.0.0.0` ein. Ohne bekannte Adresse wird jetzt nichts eingetragen; ein so entstandener Eintrag wird beim Update entfernt.
- Unbekannte Adressen (`0.0.0.0`) werden weder gesperrt noch als externe Meldung gezählt.

## 3.3.0 (2026-12-03)

### Wartung
- Neu: Zeitplan für die Website-Wartung. Unter Upkeep > Wartung lassen sich Beginn und/oder Ende festlegen; die Website geht von selbst in Wartung bzw. wieder online (geprüft bei jedem Seitenaufruf, kein Cronjob nötig). Die Übersicht zeigt den Zeitplan.
- Die Wartungsseite zeigt das geplante Ende („Voraussichtlich wieder erreichbar: …“, je Sprache anpassbar), lädt danach selbst neu und sendet `Retry-After` bis zu diesem Zeitpunkt.
- Konsole: `upkeep:mode frontend on --until="+2 hours"` bzw. `--from=…`.
- Wartungs-API: `set_frontend` nimmt optional `until` an; `status` liefert `frontend_start_at` und `frontend_end_at`.
- Wartungs-API: `status=false`, `off` oder `no` schaltete die Wartung ein (einfacher Bool-Cast). `status` wird jetzt streng ausgewertet; fehlt der Parameter oder ist er ungültig, antwortet die API mit HTTP 400.

### Proxy und CDN
- Die Adresslisten von Cloudflare und Imperva lädt der Cronjob „IPS-Bereinigung“ (und `upkeep:ips:cleanup`) wöchentlich neu. Eine geladene Liste wird nur übernommen, wenn sie plausibel ist; sonst gilt die eingebaute.
- Eine manuelle Bereichssperre, die einen vertrauenswürdigen Proxy oder ein CDN-Netz enthält, wird abgelehnt.
- Der Hinweis auf einen unbekannten Proxy erscheint auch auf der Übersicht (nur Admins).

### E-Mail-Schutz
- Die mitgelieferten Code-Injection- und Spam-Muster schlugen bei gewöhnlichen Formulartexten an und blockierten die Mail, z. B. „Please include my order number“, „We require a quote“, „Heizungssystem (Gas)“, „Thanks; ideally Monday“ oder „Skills: JavaScript: 5 Jahre“. Die Muster verlangen jetzt Code-Kontext und Wortgrenzen. Beim Update werden unveränderte Standardmuster ersetzt; selbst geänderte bleiben.
- Die Musterkategorien `bogus_code`, `apt_patterns`, `zero_day` und `email_specific` wurden angezeigt, aber nie ausgewertet. Sie entfallen.
- Blockierte Inhalte führten entgegen der Dokumentation nach drei Treffern zur IP-Sperre durch das IPS. Zur Sperre zählen jetzt nur überschrittene Versandgrenzen und Header-Injection.
- IPv6: Der Zähler für blockierte Versuche wurde nach einer Sperre nicht zurückgesetzt.
- Eine IPS-Sperre hat Vorrang vor einem schwächeren Eintrag in der Mail-Blocklist.
- Blocklist: Einträge gelten nur noch für ihren Typ. Typ `pattern` passt auf die ganze Adresse, mit `*` als Platzhalter (`*@spam.example`) oder als Teiltext.
- Mitgelieferte Badwords: Bearbeiten schaltete den Status um, statt ihn zu setzen (Backend und API).
- Badwords: Ein Regex-Eintrag ließ sich nicht in einfachen Text umwandeln.
- Statistik: „Blockierte E-Mails“ zählte versendete Mails mit. Gezählt werden jetzt protokollierte Blockierungen.
- API: Beim Ändern eines Blocklist-Eintrags ohne `type` wurde der Eintrag als E-Mail-Adresse behandelt. Der Typ bleibt jetzt erhalten, ein Typwechsel braucht einen neuen `entry`; Domains werden geprüft. Fehlversuche zählen bei IPv6 je /64-Netz.

### Berichte
- Sammelberichte: Dateien, die älter als das Intervall waren (z. B. vor dem Einrichten des Cronjobs), wurden nie versendet. Jetzt gehen alle offenen Berichte raus, höchstens 50 Anhänge je Mail, und gelöscht wird nur, was angehängt war.
- `upkeep:mail-reporting:send-bundle` filterte strenger als der Cronjob und verlor dabei Stundendateien. Die Konsole nutzt jetzt dieselbe Logik.
- Werte aus Anfragen (Adresse, Muster, User-Agent) erscheinen in Berichtsmails nicht mehr als Link oder Formatierung.

## 3.2.0 (2026-12-03)

- Hinter einem CDN oder Proxy sperrte Upkeep den Proxy und damit alle Besucher, solange dessen Adresse nicht unter „Vertrauenswürdige Proxys“ eingetragen war: Alle Anfragen kamen scheinbar von wenigen Adressen, schon wenige Treffer oder das Anfragelimit lösten eine Sperre aus, und niemand konnte sich mehr anmelden. Neu:
  - **Bekannte CDNs erkennen** (Einstellungen > Allgemein > Netzwerk, standardmäßig an): Anfragen aus den veröffentlichten Netzen von Cloudflare und Imperva (Incapsula) gelten mit der Adresse aus `CF-Connecting-IP` bzw. `Incap-Client-IP`. Diese Kopfzeilen setzt das CDN selbst. `X-Forwarded-For` wird dafür bewusst nicht ausgewertet, weil es sich über CDN-Dienste fälschen lässt.
  - **Lokale Proxys erkennen** (standardmäßig an): Von Loopback, privaten Netzen und der eigenen Server-Adresse wird `X-Forwarded-For` übernommen, z. B. hinter nginx, Traefik oder einem Docker-Proxy. Für Intranets, deren Besucher direkt aus einem privaten Netz kommen, abschaltbar.
  - Vertrauenswürdige Proxys und CDN-Adressen werden nie gesperrt, weder automatisch noch von Hand. Die verdächtige Anfrage selbst wird weiterhin abgewiesen.
  - Bestehende automatische Sperren solcher Adressen hebt die Bereinigung auf (nach dem Update sofort). Manuelle Sperren bleiben.
  - Hinweis in den Einstellungen, wenn die eigene Anfrage über einen Proxy kommt, den Upkeep nicht kennt.
- `Incap-Client-IP` und `True-Client-IP` werden hinter eingetragenen Proxys ebenfalls ausgewertet.
- Die Anzeige „Ihre IP-Adresse“ in den Einstellungen und die eigene Adresse, die bei der Installation in die erlaubten IPs übernommen wird, berücksichtigen jetzt den Proxy.

## 3.1.2 (2026-12-03)

- Intrusion Prevention: neue Signaturen für SQL-Injection in der Adresse, die bisher nicht erkannt wurden, weil sie ohne `SELECT … FROM` bzw. `UNION SELECT` auskommen:
  - fehlerbasiert (`EXTRACTVALUE(…)`, `UPDATEXML(…)`), Zeichen-Verkettung (`CHR(113)||…`, `CHAR(113)+CHAR(…)`), zeitbasiert (`SLEEP(5)`, `PG_SLEEP`, `BENCHMARK`, `WAITFOR DELAY`) – kritisch, sofortige Sperre.
  - Sonden: Spaltenzahl abtasten (`ORDER BY 1000--`), Bool-Vergleiche (`' AND 'x'='x`, `1 AND 1=1--`) – hoch.
  - Gegen den Zugriffsverlauf einer großen Website geprüft (175.000 verschiedene Adressen): keine Fehltreffer.
- Intrusion Prevention: Signaturen werden jetzt auch in Adressen gesucht, die nur `+`, `'` oder `-` enthalten. Mit `+` statt `%20` kodierte Angriffe (`?id=1+ORDER+BY+1--`) wurden vorher gar nicht erst geprüft.

## 3.1.1 (2026-11-04)

- Formularschutz: Ausnahmen lassen sich unter Einstellungen > Formularschutz selbst festlegen:
  - **Ausgenommene Seiten (URL-Pfade):** Formulare auf diesen Seiten werden nicht geprüft, z. B. `/service/newsletter/newsletter-bestaetigung/`. Ein Pfad pro Zeile, gilt für alles darunter, `*` als Platzhalter.
  - **Ausgenommene Feldtypen und Validierungen:** z. B. `ynewsletter_auth`. Erfasst den Feldtyp und bei `validate`/`action` deren Namen, auch längere Namen mit gleichem Anfang. Vorbelegt mit `ycom_auth` (bisher fest eingebaut).
  - **Selbst abgeschickte Formulare ausnehmen** (Schalter, standardmäßig an): siehe nächster Punkt.
- Formularschutz: Formulare, die der Code selbst abschickt (`setObjectparams('send', 1)` bzw. `objparams|send|1`), werden nicht mehr abgewiesen. Betroffen waren vor allem Bestätigungslinks für Newsletter und Double-Opt-in (z. B. YNewsletter mit `ynewsletter_auth`): Sie werden beim Aufruf des Links verarbeitet, ohne dass das Formular je angezeigt wird. Ohne angezeigtes Formular fehlte das Zeit-Token, und Upkeep meldete „Ihre Nachricht konnte nicht gesendet werden“. Von Besuchern abgeschickte Formulare werden weiterhin geprüft: YForm übernimmt `send` aus dem Request erst nach der Prüfung, die Ausnahme lässt sich von außen nicht auslösen.

## 3.1.0 (2026-10-22)

- Neu: Empfehlungen prüfen die PHP-Version auf bekannte Sicherheitslücken in PHP selbst, zuerst die kritischen RCE-Lücken CVE-2026-109618 und CVE-2026-109619 vom 21.10.2026 (gefixt in 8.2.35, 8.3.36, 8.4.27, 8.5.12; 8.1 und älter ohne Fix). Solange die Version betroffen ist, nennt der Punkt die noch fehlenden Übergangsmaßnahmen (`session.upload_progress.enabled`, `fatal_error_backtraces`, `memory_limit`, `post_max_size`). Abwehren kann Upkeep diese Lücken nicht, nur melden. Weitere Lücken über den Extension Point `UPKEEP_PHP_ADVISORIES`.
- Empfehlungen: `memory_limit = -1` gilt nicht mehr als kritisch, solange es als Übergangsmaßnahme gegen eine offene PHP-Lücke empfohlen ist.
- Berichte: Auch bei Sammelversand kommt eine Sofort-Mail, sobald ein kritischer Punkt der Empfehlungen neu offen ist. Beim ersten Scan nach dem Update nur für PHP-Lücken.
- Konsole: `upkeep:security:scan` brach mit Symfony Console ab 7.2 ab („An option named "silent" already exists“). Dort gilt jetzt die globale Option `--silent`.

## 3.0.2 (2026-10-19)

Sicherheitsupdate. Danke für den Sicherheitshinweis aus der Community.

- Ausgeschaltete Bereiche (Weiterleitungen, Formularschutz, E-Mail-Schutz, Empfehlungen, Sperren/Positivliste/Muster bei ausgeschaltetem Schutz) verschwinden aus dem Menü; ein direkter Aufruf zeigt nur noch einen Hinweis und erlaubt keine Bearbeitung.
- Neu: Konsolenbefehl `upkeep:ips:unblock <ip> [--allow]` als Notausgang, falls ein Admin sich selbst ausgesperrt hat.
- IPS: Ein einzelner Treffer sperrt nicht mehr dauerhaft. Kritische Treffer sperren 24 Stunden; dauerhaft erst, wenn dieselbe Adresse innerhalb von 7 Tagen dreimal kritisch auffällt. Bisher konnten Dritte Besucher dauerhaft sperren lassen.
- IPS: Anfragen, die eine fremde Website im Browser des Besuchers auslöst (eingebettete Bilder, Skripte usw.), werden nur protokolliert und nicht an fail2ban gegeben. Erst viele solcher Treffer in kurzer Zeit (20 in 10 Minuten) sperren eine Stunde, selbst aufhebbar – sonst könnten Scanner sich mit gefälschten Kopfzeilen tarnen.
- IPS: Das Standardmuster „/*“ (SQL-Kommentar) war zu breit und wird auf einen vollständigen Kommentarblock eingeengt. Bestehende Installationen werden angepasst; von Ihnen geänderte Muster bleiben unverändert.
- IPS: Ablaufzeiten von Sperren und Positivliste werden mit derselben Uhr geschrieben und geprüft. Bei unterschiedlichen Zeitzonen von PHP und Datenbank dauerten Sperren bisher länger oder kürzer als eingestellt.
- IPS: Die Abstufung für „normale“ REDAXO-Adressen greift nicht mehr bei kodierten Zeichen in den Parametern und nie bei kritischen Treffern.
- Selbst-Entsperrung: Entsperren heißt nicht, dass die Adresse nicht mehr überwacht wird. Sie kommt nicht mehr auf die Positivliste, sondern wird nur markiert und weiter vollständig geprüft. Jede neue Sperre in dieser Zeit lässt sich nicht noch einmal selbst aufheben. Eine Rechenaufgabe zum Entsperren gibt es nur bei einer eigenen automatischen Sperre und nur, solange das Tageslimit nicht erreicht ist. Das Tageslimit lässt sich durch gleichzeitige Anfragen nicht mehr überschreiten. `ips_unlock_max = 0` schaltet die Selbst-Entsperrung aus.
- Selbst-Entsperrung: Bestehende Einträge aus 3.0.0/3.0.1 werden beim Update zu Markierungen. Die Positivliste zeigt sie in einer eigenen Liste „Selbst entsperrt – weiter überwacht“. Andere Einträge derselben Adresse (z. B. vom Admin) werden nicht mehr überschrieben.
- Zähler und Bremsen (Wartungspasswort, Selbst-Entsperrung, Rechenaufgaben, Schnittstellen, Formular- und E-Mail-Schutz) zählen IPv6-Adressen je /64-Netz. Das Wartungspasswort hat zusätzlich eine Obergrenze über alle Adressen (50 Fehlversuche in 15 Minuten).
- Positivliste: Bereiche größer als /16 (IPv4) bzw. /32 (IPv6) werden abgelehnt. Eigene Muster brauchen mindestens 3 Zeichen.
- fail2ban: URI, Muster und Typ stehen in der Logzeile maskiert in Anführungszeichen. Empfohlener, verankerter `failregex` in der README.
- Wartung: Freigegebene Pfade (`UPKEEP_ALLOWED_PATHS`) gelten nur noch an Pfadgrenzen (`/media` gibt nicht mehr `/media-x` frei).
- Wartungs-API: Das Token als Parameter in der Adresse ist veraltet (funktioniert noch); bitte den Header verwenden.
- Listen-Cache: Ein paralleler Request kann keinen veralteten Stand mehr in den Cache schreiben.
- Datenbank: Die Kategorie der Positivliste ist in Installation und Update einheitlich `varchar(50)`.
- Neu: Statistik zu Treffern, Sperren und Arten (Schutz > Statistik, nur Admins).
- IPS: Deutlich mehr Scanner und Pentest-Werkzeuge werden am User-Agent erkannt (z. B. Nuclei, ffuf, feroxbuster, WPScan, WhatWeb, zgrab, Commix). Erkannt wird nur das ganze Wort, damit ähnliche Namen nicht anschlagen. Allgemeine Bibliotheken wie curl bleiben erlaubt. Die Liste lässt sich über den Extension Point `UPKEEP_IPS_SCANNER_AGENTS` anpassen.
- IPS: Kopfzeilen und Cookies werden auf eindeutige Angriffe geprüft (Log4Shell, Shellshock, Spring4Shell, Rückruf-Adressen von Scannern), die Adresse zusätzlich auf eingeschleuste Kopfzeilen.
- IPS: POST-Anfragen im Frontend werden auf dieselben eindeutigen Signaturen geprüft (höchstens 64 KB, keine SQL-Wörter). Das Backend ist nicht betroffen.
- IPS: Ungewöhnliche HTTP-Methoden (TRACE, TRACK, DEBUG, CONNECT; WebDAV) werden erkannt.
- IPS: Neu „Verzeichnis-Suche“: Viele Fehlerseiten (404) in kurzer Zeit sperren eine Stunde, selbst aufhebbar. Standard an, Schwelle einstellbar (30 in 60 Sekunden). Bilder, Medien, eingebettete Anfragen und verifizierte Suchmaschinen zählen nicht.
- IPS: Neue Standardmuster für bekannte Lücken anderer Systeme (Laravel, PHPUnit, ThinkPHP, Spring Boot, Router, VPN-Geräte), Zugangsdaten und Editor-Dateien, Sicherungen und Datenbank-Exporte, Template-Injection, Stream-Wrapper, Nullbytes und Cloud-Metadaten. Beim Update werden nur fehlende Muster ergänzt.
- IPS: Anfragen ohne User-Agent werden nur protokolliert. Niedrige Treffer zählen nicht mehr zu den wiederholten Verstößen.
- Statistik und Ereignisse zeigen für alle Arten verständliche Bezeichnungen.
- IPS: Angemeldete Backend-Nutzer werden nie mehr gesperrt, im Frontend wie im Backend. Ihre Treffer werden nur protokolliert („Nur protokolliert (angemeldet)“, in Statistik und Ereignissen) und zählen weder als Verstoß noch zur Verzeichnis-Suche oder zum Anfragelimit. Eine Session wird dafür nur geprüft, wenn der Browser ein Session-Cookie schickt; gefälschte oder abgelaufene Sitzungen zählen nicht.
- IPS: Das Backend wird jetzt ebenfalls geprüft, solange niemand angemeldet ist (z. B. die Anmeldeseite). Gesperrte Adressen erreichen damit auch die Anmeldeseite nicht mehr. Für die eigenen festen Adressen bitte die Positivliste nutzen.
- IPS: Zu breite Standardmuster eingeengt, weil sie normale Adressen und Suchbegriffe trafen:
  - Pfade anderer Systeme (`/admin`, `/administrator`, `/modules/`, `/templates/`, `/plugins/`, `/themes/`, `/core/`, `/components/`, `/libraries/`, `/node/`, `/manager/`, `/dashboard/`, `/control/`, `/mysql/`, `/cpanel/`, `/webmail/`, `/user/login`, `/fileadmin/`, `/sites/default/`) zählen nur noch am Anfang des Pfads und sind „mittel“ statt „hoch“: Ein einzelner Aufruf sperrt nicht mehr, wiederholte schon. `/de/administration/` oder `/redaxo/` treffen nicht.
  - Shell-Befehle (`bash`, `sh`, `powershell`, `curl`, `wget`, `nc`, `cat`, `more`, `rm` …) zählen nur noch als Befehl, also nach `;`, `|`, `&&`, `` ` ``, `$(` oder einem Zeilenumbruch bzw. mit typischen Angaben wie `bash -c` oder `curl http://`. Suchbegriffe wie „cat food“ oder „more information“ und Adressen wie `/web-sh-shop/` treffen nicht mehr, `;cat /etc/passwd` weiterhin.
  - IP-Adresse mit Port nur noch als Ziel in einer URL (`//1.2.3.4:8080`, „mittel“); `/config.php` und `/settings.php` nur noch als aufgerufene Datei, nicht in Parametern oder Teilen eines Pfads. `/admin.php` nur noch als aufgerufene Datei.
  - Systemdateien (`passwd`, `shadow`, `hosts`) zählen nur noch mit Systempfad (`/etc/…`, `../`) bzw. `httpd.conf`; eine Suche nach „hosts“ trifft nicht mehr.
  - `select … from` zählt nur noch mit SQL-Merkmalen (Anführungszeichen oder `union`/`and`/`or` davor, `*`, SQL-Funktionen, Systemtabellen). Sätze wie „select a size from the list“ treffen nicht mehr.
  - Beim Update werden nur Muster angepasst, die noch genau dem Standard entsprechen (Muster, Schweregrad, eingeschaltet). Von Ihnen geänderte oder abgeschaltete Muster bleiben unverändert.

## 3.0.1 (2026-10-17)

- Fix: Das IPS hat Besucher gesperrt, die den Einstieg der Website direkt aufrufen (`/index.php` ohne Parameter). Das Muster für Skript-Endungen (`\.php$`) schlug auf die eigene Datei an. Beim Skript, das die Anfrage ausführt, prüft das IPS jetzt nur die Parameter; Angriffe dort werden weiterhin erkannt.

## 3.0.0 (2026-10-17)

- Formularschutz: Bei „Ausgenommene Formulare“ wird erklärt, was der Formularname ist, wie man ihn vergibt und wie man ein Formular direkt ausnimmt; bisher erkannte Formularnamen werden angezeigt. Warnung, wenn der Standardname „formular“ eingetragen wird.

## 3.0.0-beta1 (2026-10-17)

Komplett überarbeitet: Sicherheit nach aktuellem Stand, neue Oberfläche, Formularschutz für YForm, Speicherübersicht. Das Update von 2.x übernimmt Einstellungen, Rechte und Daten automatisch.

### Sicherheit

- Sperrbildschirm: Das alte Rechen-Captcha ließ sich fälschen; jede IP konnte entsperrt und auf die Positivliste gesetzt werden. Ersetzt durch ALTCHA (Proof-of-Work, ohne Cookies, ohne Fremddienst). Entsperrt wird nur die eigene IP, begrenzt und gegen Wiederverwendung geschützt.
- IP-Erkennung: Proxy-Header (X-Forwarded-For, CF-Connecting-IP usw.) wurden ungeprüft übernommen. Damit ließen sich Sperren umgehen und fremde IPs sperren. Jetzt gilt `REMOTE_ADDR`; Proxy-Header nur von eingetragenen vertrauenswürdigen Proxys.
- CSRF-Schutz und POST für alle Aktionen im Backend; reflektiertes XSS auf der Seite der gesperrten IPs behoben; Ausgaben durchgehend escaped.
- IPS: Die Ausnahme für „legitime“ Adressen ließ sich mit `?a=1` umgehen – jetzt werden Muster zuerst geprüft. Eigene Muster werden beim Speichern geprüft (auch gegen ReDoS). Fehler führen nicht mehr zu einer Fehlerseite für alle Besucher.
- Wartung: Passwort nur noch als Hash, nur per POST, begrenzte Fehlversuche; der Umgehungs-Link braucht einen geheimen Wert (`?access=1` reichte bisher). Freischaltungen enden, wenn Passwort oder Link geändert werden.
- System-Health-API: lieferte Daten auch nach „ungültiger Schlüssel“ und ohne gesetzten Schlüssel. Jetzt immer Schlüssel, nur 403 ohne Inhalt, keine Datenbank-Zugangsdaten mehr in der Ausgabe.
- Wartungs-API und E-Mail-Schutz-API: Token im Header, Vergleich mit konstanter Laufzeit, Begrenzung von Fehlversuchen, Schalt-Aktionen nur per POST.
- Keine Session mehr für jeden Besucher im Frontend; keine eigenen Einträge je IP in `rex_config`; keine Downloads oder externen Abrufe beim Seitenaufruf.

### Neu

- Eine Übersicht für alle, je nach Rolle mit passenden Kacheln; Wartung direkt dort schalten.
- Einstellungen an einer Stelle, aufgebaut wie die macOS-Systemeinstellungen; je Funktion ein Schalter, der sie wirklich ein- und ausschaltet. Bisher nur per Code einstellbare Werte (Anfragen begrenzen, Aufbewahrung, Bereinigung) haben jetzt Felder.
- Formularschutz für YForm: hängt sich automatisch ein, ohne Feld und ohne Captcha. Prüft Falle, Zeitstempel, unsichtbare Rechenaufgabe, Verhalten, KI-Agenten (Web Bot Auth, bekannte Kennungen), Inhalt und Häufigkeit. Seite mit abgewiesenen Einsendungen.
- Speicherübersicht wie in macOS (Medien nach Art, Datenbank, Cache, Backups, Logs, System), auch für Redakteure.
- Empfehlungen statt Security Advisor: ruhige Liste, prüft nur auf Knopfdruck, per Cronjob oder Konsole; Ausblenden für eine einstellbare Zeit; Bericht als JSON.
- Cronjob-Typen für Empfehlungen und Speicher; Konsolenbefehl `upkeep:storage`.
- Ansprechpartner für Redakteure in der Übersicht.
- Dunkles Theme; alle Texte auf Deutsch und Englisch (viele Platzhaltertexte aus 2.x ersetzt).

### Geändert

- Neue Navigation: Übersicht, Wartung, Schutz, Empfehlungen, Speicher, Einstellungen. Alle Rechte sind angemeldet und Rollen zuweisbar; alte Rechte werden beim Update übertragen.
- E-Mail-Schutz prüft nur noch Inhalte aus Besucher-Eingaben, bricht die Seite nicht mehr ab und meldet Inhalts-Treffer nicht mehr an das IPS (keine Sperren echter Besucher durch eigene Vorlagen).
- IPS-Ereignisse werden zusammengefasst und begrenzt; Bereinigung höchstens stündlich statt zufällig bei Anfragen.
- Berichte: Ereignisse für Wartung und Empfehlungen werden jetzt wirklich ausgelöst; Fehler aus dem System-Log kommen in den Sammelbericht.
- Menü zeigt nur noch an, wenn Wartung aktiv ist.

### Entfernt

- Getrennte Menü-Schalter `*_enabled`, versteckte Admin-Einstellungsseite, zweites Admin-Dashboard, veraltete Dateien (`api/security_advisor.php`, `api/system_health.php`, Testdateien, leere oder fehlerhafte CSS/JS-Dateien).

## 2.2.7 (2026-06-04)

- Fix: Admin-Dashboard zeigt keine ins Leere laufenden Links mehr, wenn Security Advisor oder IPS deaktiviert sind (Issue #59).
- Fix: Mail-Security-Filter greift nur noch im Frontend und blockiert keine Backend-Aktionen mehr (Issue #63).

## 2.2.6

- Siehe Git-Historie und bestehende Release-Notizen.
