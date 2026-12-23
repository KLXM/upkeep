# Upkeep

Wartung, Schutz und Überblick für REDAXO-Websites – in einem AddOn, übersichtlich und einfach einzustellen.

- **Übersicht für alle:** Admins, Redakteure und Kunden sehen dieselbe Startseite – mit den Kacheln, die zu ihrer Rolle passen.
- **Wartung:** Website oder Backend sperren, mit Passwort, freigegebenen IPs oder geheimem Vorschau-Link. Auch je Domain (YRewrite).
- **Schutz (IPS):** erkennt Angriffe und sperrt auffällige Adressen. Gesperrte Menschen können sich auf dem Sperrbildschirm selbst freischalten (ALTCHA).
- **Guard:** derselbe Schutz für Software außerhalb von REDAXO im selben Webroot, z. B. ein Forum (fertig für Flarum 2).
- **Content Security Policy:** Richtlinie für Website und Backend, mit Scanner und Meldungen aus dem Betrieb.
- **Formularschutz:** schützt YForm-Formulare im Frontend vor Spam, Bots und KI-Agenten – ohne zusätzliches Feld und ohne Captcha.
- **E-Mail-Schutz:** prüft E-Mails, die über die Website verschickt werden.
- **Weiterleitungen:** Domains und Adressen umleiten.
- **Empfehlungen:** ruhige Hinweise zu Sicherheit und Betrieb, geprüft auf Knopfdruck oder per Cronjob.
- **Speicher:** wie in macOS – Bilder, Videos, Dokumente, Datenbank, Cache, Backups auf einen Blick.
- **Berichte und Schnittstellen:** E-Mail-Berichte, Wartungs-API, System-Health-API, CSP-Meldungen.

![Upkeep: Übersicht mit Status, Schutz, Formularen, Empfehlungen und Speicher](https://raw.githubusercontent.com/KLXM/upkeep/assets/upkeep-overview.png)

Voraussetzungen: REDAXO ab 5.18.1, PHP ab 8.2. Optional: YForm (Formularschutz), YRewrite (Wartung je Domain), PHPMailer (E-Mail-Schutz, Berichte), Cronjob (automatische Aufgaben).

## Installation und Update

Installation über den Installer im Backend oder per Konsole:

```bash
php redaxo/bin/console install:download upkeep 3.0.0
php redaxo/bin/console package:install upkeep
```

Bei der Neuinstallation wird ein zufälliges Passwort für die Wartungsseite erzeugt und einmal angezeigt. Ihre eigene IP-Adresse wird freigegeben.

### Update von 2.x

Das Update übernimmt alle Einstellungen, Tabellen und Daten automatisch. Was sich gegenüber 2.x ändert, steht in der folgenden Tabelle – bitte vor dem Update lesen (die Übersicht zeigt dazu keinen Hinweis mehr).

| Was | Verhalten in 3.0 |
|---|---|
| Passwort der Wartungsseite | wird nur noch als Hash gespeichert; das bisherige Passwort gilt weiter |
| Umgehungs-Link | braucht jetzt einen geheimen Wert: `?access=<geheim>`. Alte Links wie `?access=1` funktionieren nicht mehr. Den neuen Link finden Sie unter Einstellungen > Wartung. |
| Rechte | `upkeep[frontend]` wird zu `upkeep[maintenance]`, `upkeep[security]` zu `upkeep[ips]`, `upkeep[forms]`, `upkeep[advisor]` und `upkeep[reporting]`. Bestehende Rollen werden angepasst. |
| Menü-Schalter `*_enabled` | entfallen. Je Funktion gibt es einen Schalter unter Einstellungen > Allgemein; ausgeschaltet heißt jetzt wirklich aus. |
| Captcha auf dem Sperrbildschirm | ersetzt durch ALTCHA (ohne Cookies, ohne Fremddienst). `ips_captcha_trust_duration` wird zu `ips_unlock_hours`. |
| IP-Erkennung | nutzt `REMOTE_ADDR`. Cloudflare, Imperva (Incapsula) und lokale Proxys (Loopback, private Netze, eigener Server) erkennt Upkeep seit 3.2.0 selbst. Andere Load-Balancer, CDNs oder Reverse-Proxys tragen Sie unter Einstellungen > Allgemein > Netzwerk > Vertrauenswürdige Proxys ein. Proxy-Adressen werden nie gesperrt. |
| APIs | Token und Schlüssel bevorzugt im Header; Schalt-Aktionen der Wartungs-API nur per POST; die System-Health-API braucht immer einen Schlüssel. |

## Bedienung

### Übersicht

Die Startseite zeigt oben, ob die Website online oder im Wartungsmodus ist. Wer das Recht `upkeep[maintenance]` hat, schaltet die Wartung direkt dort ein und aus. Darunter folgen Kacheln für Schutz, Formulare, E-Mail-Schutz, Empfehlungen, Weiterleitungen und Speicher – jeweils nur mit dem passenden Recht. Admins sehen zusätzlich Systemangaben. Ein Ansprechpartner (Einstellungen > Allgemein) erscheint für alle Benutzer.

Die Übersicht prüft und berechnet nichts Aufwendiges: Alle Zahlen kommen aus Zwischenspeichern.

### Einstellungen

![Upkeep: Einstellungen › Allgemein mit Funktionsschaltern und Netzwerk](https://raw.githubusercontent.com/KLXM/upkeep/assets/upkeep-settings.png)

Alle Einstellungen liegen an einer Stelle (Upkeep > Einstellungen, nur Admins) – aufgebaut wie die Systemeinstellungen von macOS:

| Bereich | Inhalt |
|---|---|
| Allgemein | Funktionen ein- und ausschalten, Ansprechpartner, vertrauenswürdige Proxys |
| Wartung | Zugang während der Wartung, Passwort, Umgehungs-Link, Statuscode, Texte der Wartungsseite je Sprache |
| Weiterleitungen | Schalter, Verwaltung der Regeln |
| Schutz (IPS) | Nur beobachten, Selbst-Entsperrung, Anfragen begrenzen, Protokoll, Bereinigung, Länder-Datenbank |
| Formularschutz | Schutzstufe, Prüfungen, Meldung, Ausnahmen, Schwellen |
| E-Mail-Schutz | Prüfungen, Versandgrenzen, Absender, Benachrichtigung, Bereinigung |
| Empfehlungen | Schalter, Dauer für ausgeblendete Empfehlungen |
| Berichte | Empfänger, Versandart, Anlässe, Test-E-Mail |
| Schnittstellen | Token der Wartungs-API, Schlüssel der System-Health-API |

### Wartung

![Upkeep: Wartung mit Schaltern für Frontend und Backend und Zeitplan](https://raw.githubusercontent.com/KLXM/upkeep/assets/upkeep-maintenance.png)

- **Website (Frontend):** Besucher sehen die Wartungsseite (HTTP 503 mit `Retry-After`, wählbar 403). Zugang behalten: angemeldete Backend-Benutzer (abschaltbar), freigegebene IP-Adressen und Netze, Besucher mit dem Passwort, Aufrufe mit dem geheimen Umgehungs-Link.
- **Zeitplan:** Unter Wartung lässt sich ein Beginn und/oder ein Ende festlegen. Die Website geht dann von selbst in Wartung bzw. wieder online. Die Wartungsseite zeigt das geplante Ende („Voraussichtlich wieder erreichbar“), lädt danach selbst neu und meldet es Suchmaschinen als `Retry-After`.
- **Backend:** Nur Admins können sich anmelden. Admins, die als Redakteur angemeldet sind, sehen einen Hinweis.
- **Domains:** Mit YRewrite gilt die Wartung für alle Domains oder nur für ausgewählte.
- Die Wartungsseite ist mehrsprachig; Texte je Sprache pflegen Sie unter Einstellungen > Wartung.
- Das Passwort lässt nur fünf Fehlversuche je IP (bei IPv6 je /64-Netz) in 15 Minuten zu und wird nur per POST angenommen. Nach 50 Fehlversuchen insgesamt in 15 Minuten nimmt die Seite vorübergehend gar kein Passwort an.
- Freigegebene IP-Adressen der Wartung umgehen auch die Prüfungen des IPS (sie gelten wie die Positivliste). Tragen Sie dort nur Adressen ein, denen Sie voll vertrauen.

### Schutz (IPS)

Das IPS prüft jede Anfrage im Frontend und im Backend auf bekannte Angriffsmuster (SQL-Injection, Pfad-Manipulation, Zugriffe auf Schwachstellen anderer Systeme usw.). Je nach Schwere wird die Anfrage protokolliert oder die Adresse gesperrt. „Nur beobachten“ protokolliert, ohne zu sperren.

![Upkeep: Ereignisse des Schutzes mit Schweregrad, Muster und Aktion](https://raw.githubusercontent.com/KLXM/upkeep/assets/upkeep-protection-events.png)

- **Angemeldete Backend-Nutzer** werden nie gesperrt – weder im Frontend noch im Backend. Ihre Treffer stehen nur im Protokoll (Ergebnis „Nur protokolliert (angemeldet)“, zusammengefasst), zählen nicht als Verstoß, nicht zur Verzeichnis-Suche und nicht zum Anfragelimit und gehen nicht an fail2ban oder die Berichte. Geprüft wird die Anmeldung nur, wenn ein Session-Cookie mitkommt, und dann vollständig über REDAXO (abgelaufene oder gefälschte Sitzungen zählen nicht). Ohne gültige Anmeldung – auch auf der Anmeldeseite des Backends – gilt alles wie bisher: erkennen und sperren. Gesperrte Adressen erreichen damit auch die Anmeldeseite nicht mehr; für feste Adressen des eigenen Büros ist die Positivliste gedacht.

- **Sperrstufen:** Hoch: 1 Stunde. Kritisch: 24 Stunden. Dauerhaft erst, wenn dieselbe Adresse innerhalb von 7 Tagen dreimal kritisch auffällt – ein einzelner Treffer sperrt nie dauerhaft. Mittel: ab drei Treffern in 24 Stunden 30 Minuten.
- **Schweregrad nach Wirkung:** Kritisch sind Angriffe (Shells, SQL-Injection, Codeausführung) und Dateien, die auf einem REDAXO-Server wirklich liegen und Zugangsdaten verraten können (`.env`, `.git`, YAML-Konfigurationen). Hoch sind Zugriffe, die nur schaden, wenn die Datei zufällig existiert (Sicherungskopien, `config.php`, `xmlrpc.php`). Mittel ist die Suche nach Pfaden anderer CMS (`/wp-admin`, `/wp-login.php`, `/wp-config.php`, `/typo3/` …): Auf REDAXO gibt es sie nicht, die Anfrage endet mit einer 404-Seite. Ein allgemeines Muster wie „jede Adresse auf .php“ gilt nur, wenn kein bestimmteres Muster trifft.
- **Anfragen fremder Websites:** Bindet eine andere Website eine Adresse Ihrer Seite ein (Bild, Skript, Stylesheet), schickt der Browser des Besuchers die Anfrage, nicht der Besucher selbst. Solche Anfragen (Kopfzeile `Sec-Fetch-Site: cross-site`, kein Seitenaufruf, kein POST) werden nur protokolliert und nicht an fail2ban gegeben. So kann niemand fremde Besucher per eingebettetem Bild sperren lassen. Weil sich diese Kopfzeilen fälschen lassen, sperren erst viele solcher Treffer in kurzer Zeit (20 in 10 Minuten) für eine Stunde – selbst aufhebbar.
- **Ereignisse, gesperrte IPs, Positivliste, Muster:** unter Upkeep > Schutz. Eigene Muster werden beim Speichern geprüft, auch auf zu aufwendige Ausdrücke, und brauchen mindestens 3 Zeichen. Bereiche auf der Positivliste dürfen höchstens /16 (IPv4) bzw. /32 (IPv6) groß sein.
- **Sperrbildschirm:** zeigt den Grund (allgemein), die eigene IP, den Zeitpunkt und den Kontakt. Das Widget braucht HTTPS.
- **Fehlertolerant:** Fehlt eine Tabelle oder tritt ein Fehler auf, bleibt die Website erreichbar; der Fehler steht im System-Log.
- **Zeit:** Alle Ablaufzeiten werden mit der Uhr von PHP geschrieben und verglichen. Unterschiedliche Zeitzonen von PHP und Datenbank verlängern oder verkürzen Sperren nicht mehr.

#### Was erkannt wird

- **Bekannte Angriffsmuster in der Adresse:** SQL-Injection, Pfad-Manipulation, Einschleusen von Code und Vorlagen (z. B. `{{7*7}}`), PHP-Stream-Wrapper, Nullbytes, Zugriffe auf Cloud-Metadaten (SSRF).
- **Suche nach Lücken anderer Systeme:** WordPress, TYPO3, Drupal, Joomla, Laravel, PHPUnit, ThinkPHP, Spring Boot, Router und VPN-Geräte, Outlook Web Access.
- **Suche nach vertraulichen Dateien:** `.env`, `.git`, Zugangsdaten (`.aws`, `.ssh`, `.htpasswd`), Editor-Einstellungen, Sicherungen und Datenbank-Exporte.
- **Scanner und Pentest-Werkzeuge** am User-Agent (z. B. sqlmap, Nikto, Nuclei, ffuf, WPScan, Acunetix), nur als ganzes Wort. Allgemeine Bibliotheken wie curl oder python-requests werden nicht gesperrt; fällt eine Anfrage von Go-http-client, python-requests, python-urllib, libwww-perl oder aiohttp zusätzlich mit einem mittleren Treffer auf, gilt sie als „hoch“.
- **Angriffe über Kopfzeilen und Cookies:** Log4Shell (auch verschleiert), Shellshock, Spring4Shell und Rückruf-Adressen von Scannern (OAST, z. B. `oast.pro`, `interact.sh`, `oastify.com`) in User-Agent, Referer, X-Forwarded-For, X-Api-Version, Cookies und weiteren Kopfzeilen; eingeschleuste Kopfzeilen (CRLF) in der Adresse.
- **Formulare im Frontend:** Der Inhalt von POST-Anfragen (höchstens 64 KB) wird nur auf eindeutige Signaturen geprüft (Log4Shell, Spring4Shell, Rückruf-Adressen, `php://filter`), nicht auf SQL-Wörter. POST-Anfragen im Backend werden nicht geprüft.
- **Ungewöhnliche HTTP-Methoden:** TRACE, TRACK, DEBUG und CONNECT (hoch), WebDAV-Methoden wie PROPFIND (mittel; Office und der Windows-Explorer sind ausgenommen). GET, POST, HEAD, OPTIONS, PUT, PATCH und DELETE bleiben unberührt.
- **Verzeichnis-Suche:** Viele Fehlerseiten (404) von einer Adresse in kurzer Zeit (Standard: 30 in 60 Sekunden) sperren eine Stunde, selbst aufhebbar. Bilder, Stylesheets, Skripte, Medien, eingebettete Anfragen, Anfragen fremder Seiten, angemeldete Backend-Nutzer und verifizierte Suchmaschinen zählen nicht mit. Einstellbar unter Einstellungen > Schutz (IPS).
- **Suche nach anderen CMS – freundliche Antwort (optional):** Unter Einstellungen > Schutz (IPS) > *Suche nach anderen CMS* lässt sich statt der Fehlerseite eine kleine, animierte Seite zeigen: „Sie suchen WordPress? Da müssen wir Sie enttäuschen.“ Gilt für die Anmeldeseiten von WordPress (`/wp-admin`, `/wp-login.php`), TYPO3 (`/typo3/`), Joomla (`/administrator/`) und Drupal (`/user/login`), nur bei Seitenaufrufen (GET/HEAD), Status 404, ohne Skripte. Welches System die Website verwendet, verrät sie nicht. Die Anfrage wird wie jede andere protokolliert; ab dem dritten Treffer in 24 Stunden sperrt das IPS wie gewohnt. Vorschau unter Werkzeuge. Standardmäßig aus.
- **Alte Dateien anderer CMS in eigenen Seiten:** Bindet eine Seite der Website selbst eine solche Adresse ein (z. B. ein Bild unter `/wp-content/uploads/` in übernommenen Inhalten), wird das nur protokolliert (niedrig) und nicht als Verstoß gezählt.
- **Ohne User-Agent:** wird nur protokolliert (niedrig), nie gesperrt. Niedrige Treffer zählen nicht zu den „wiederholten Verstößen“.

Referer und Formularinhalte kann eine fremde Website bestimmen (Link oder Formular auf ihrer Seite). Treffer dort werden bei Anfragen von fremden Seiten (`Sec-Fetch-Site: cross-site`) nur protokolliert. Die Standardmuster stehen unter Schutz > Muster und lassen sich anpassen oder abschalten; neue Muster aus Updates werden ergänzt, ohne Ihre Änderungen zu überschreiben.

#### Externe Anwendungen (Guard)

Liegt neben REDAXO weitere Software im selben Webroot (Forum, Statistik, alte Foren, statische Kurse), sieht das IPS deren Anfragen nicht: Sie booten REDAXO nicht. Der **Guard** überträgt den Schutz dorthin, ohne REDAXO zu booten und ohne Datenbankzugang:

- **Gesperrte Adressen** (automatisch, von Hand, Bereiche) bekommen auch in der Fremdsoftware eine Sperrseite mit Status 403. Die Positivliste gilt wie in REDAXO. Ist eine Sperre selbst aufhebbar, verweist die Seite auf die Website, wo der Besucher sie per ALTCHA aufhebt – danach ist auch die Fremdsoftware wieder erreichbar.
- **Echte Besucher-IP** hinter CDN/Proxy mit derselben Logik wie in REDAXO (`ClientIp`, Einstellungen zu Proxys und CDNs). Optional setzt der Guard `REMOTE_ADDR` auf diese Adresse, damit die Fremdsoftware sie selbst speichert.
- **Fehlversuche melden:** `Guard::fail('typ', 'Details')` zählt z. B. Fehl-Logins oder abgewiesene Registrierungen je Adresse (IPv6 je /64-Netz). Ab der eingestellten Grenze (Standard: 10 in 900 Sekunden) wird sofort gesperrt (Standard: 3600 Sekunden, selbst aufhebbar). `Guard::report('typ', 'medium', 'Details')` wirkt wie `reportExternalThreat()`: kritisch 24 Stunden, hoch 1 Stunde, mittel ab drei Meldungen in 24 Stunden 30 Minuten, niedrig nur Protokoll.
- **Protokoll und Sperrliste:** Ereignisse und Sperren des Guards landen in einer Warteschlange im Datenordner. upkeep übernimmt sie beim nächsten REDAXO-Aufruf (und per Cronjob „IPS-Bereinigung“ bzw. `upkeep:guard:sync`) ins Protokoll (Kategorie `external`, mit Berichten und fail2ban wie andere Treffer) und in die Sperrliste. Bis dahin sperrt der Guard selbst.
- **Monitor-Modus, ausgeschaltetes IPS:** Der Guard protokolliert dann nur.

Eingeschaltet wird der Guard unter Einstellungen > Schutz (IPS) > Externe Anwendungen. upkeep schreibt dann bei jeder Änderung an Sperren, Positivliste oder Einstellungen ein Abbild nach `redaxo/data/addons/upkeep/guard/state.php` (zusätzlich spätestens alle 5 Minuten bei einem REDAXO-Aufruf). Unter den Werkzeugen derselben Seite stehen die Code-Zeilen zum Einbinden mit den Pfaden der Installation. Ohne Einschalten legt upkeep keine Dateien an und ändert nichts. Wird der Guard ausgeschaltet, prüft eingebundene Software nichts mehr; fehlt upkeep, läuft sie unverändert.

**PHP-Software allgemein** – ganz oben in deren `index.php` (oder per `auto_prepend_file`):

```php
$upkeepGuard = __DIR__ . '/../redaxo/src/addons/upkeep/standalone/guard.php';
if (is_file($upkeepGuard)) {
    require_once $upkeepGuard;
    \KLXM\Upkeep\Guard::protect();            // gesperrt: Sperrseite (403) und Ende
    \KLXM\Upkeep\Guard::useRealRemoteAddr();  // optional: REMOTE_ADDR = echte Besucher-IP (Original in UPKEEP_PROXY_ADDR)
}

// später, z. B. nach falschem Passwort:
\KLXM\Upkeep\Guard::fail('forum_login_failed', 'Benutzer ' . $name);
```

**Flarum 2** – in `flarum/extend.php` (übersteht Flarum-Updates, eigene Extender bleiben):

```php
$upkeepGuard = __DIR__ . '/../redaxo/src/addons/upkeep/standalone/flarum/extend.php';

return array_merge(is_file($upkeepGuard) ? require $upkeepGuard : [], [
    // eigene Extender
]);
```

Die Middleware sperrt in Forum, API und Admin, bevor Flarum Sitzung und Route lädt, setzt das Attribut `ipAddress` auf die echte Besucher-IP (Beiträge, Zugangs-Token und Flarums eigene Drosselung sehen dann nicht mehr die Adresse des CDN) und meldet abgewiesene POST-Anfragen an `/login`, `/api/token`, `/register`, `/forgot` und `/reset` (Status 401, 403, 422, 429) als Fehlversuch.

Liegt der Datenordner nicht unter `redaxo/data` (z. B. moderne Struktur), vorher `define('UPKEEP_GUARD_DIR', '/pfad/zu/data/addons/upkeep/guard');` setzen.

**Eigene Anwendung anbinden** – in drei Schritten:

1. Guard in upkeep einschalten (Einstellungen > Schutz (IPS) > Externe Anwendungen). Dort stehen auch die Code-Zeilen mit den Pfaden dieser Installation.
2. `standalone/guard.php` so früh wie möglich laden und `protect()` aufrufen (oder mit eigenem Antwortobjekt, siehe unten).
3. Abgewiesene Aktionen melden: Fehlversuche mit `fail()`, alles mit Schweregrad mit `report()`.

| Methode | Zweck |
|---|---|
| `Guard::protect()` | gesperrt (und nicht auf der Positivliste): Sperrseite mit 403 ausgeben und beenden; sonst nichts |
| `Guard::isBlocked(?string $ip = null): bool` | nur prüfen, z. B. um selbst zu antworten |
| `Guard::blockPage(): array` | Sperrseite als `['status' => 403, 'headers' => […], 'body' => '…']` für PSR-7, Symfony usw. |
| `Guard::clientIp(): string` | echte Besucher-IP hinter CDN/Proxy (`0.0.0.0`, wenn unbekannt) |
| `Guard::useRealRemoteAddr()` | `$_SERVER['REMOTE_ADDR']` auf die echte IP setzen (Original in `UPKEEP_PROXY_ADDR`) |
| `Guard::isAllowlisted(?string $ip = null): bool` | Adresse steht auf der Positivliste (wird nie gesperrt) |
| `Guard::fail(string $type, string $details = '', ?int $limit = null, ?int $window = null, ?int $blockSeconds = null): bool` | Fehlversuch zählen; ab `$limit` Versuchen in `$window` Sekunden Sperre für `$blockSeconds` (Standard aus den Einstellungen). `true` = jetzt gesperrt |
| `Guard::report(string $type, string $severity = 'medium', string $details = ''): bool` | Ereignis mit Schweregrad `low`/`medium`/`high`/`critical` (Wirkung siehe oben). `true` = jetzt gesperrt |
| `Guard::isEnabled(): bool`, `Guard::status(): array` | eingeschaltet? Ordner, Alter des Abbilds, offene Sperren, Größe der Warteschlange – zum Testen |

Hinweise:
- Ereignistypen kurz und eindeutig mit Präfix der Anwendung wählen (`shop_login_failed`, `shop_register_spam`); sie erscheinen so im Protokoll und in der Statistik.
- Nur echte Fehlversuche melden (falsches Passwort, abgewiesene Registrierung, ungültiges Token) – keine 404 oder normale Validierungsfehler.
- Gibt `fail()`/`report()` `true` zurück, ist die aktuelle Anfrage noch nicht beendet: entweder normal antworten (die nächste Anfrage wird gesperrt) oder sofort `Guard::protect()` aufrufen.
- Alle Methoden sind fehlertolerant: Ist der Guard aus oder fehlt das Abbild, tun sie nichts und geben `false` zurück. Die Anwendung läuft also auch ohne upkeep.

**PSR-15-Middleware** (z. B. Slim, Mezzio; in Laravel/Symfony entsprechend als Middleware bzw. Event-Listener):

```php
use KLXM\Upkeep\Guard;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;

require_once '/pfad/zum/webroot/redaxo/src/addons/upkeep/standalone/guard.php';

final class UpkeepGuardMiddleware implements MiddlewareInterface
{
    public function __construct(private \Psr\Http\Message\ResponseFactoryInterface $responses) {}

    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        if (Guard::isEnabled() && Guard::isBlocked()) {
            $page = Guard::blockPage();
            $response = $this->responses->createResponse($page['status']);
            foreach ($page['headers'] as $name => $value) {
                $response = $response->withHeader($name, $value);
            }
            $response->getBody()->write($page['body']);
            return $response;
        }
        return $handler->handle($request->withAttribute('client_ip', Guard::clientIp()));
    }
}

// im Login-Controller nach falschem Passwort:
Guard::fail('myapp_login_failed', 'Benutzer ' . $username);
```

Die Flarum-Einbindung (`standalone/flarum/GuardMiddleware.php`) ist ein vollständiges Beispiel dafür.

Grenzen: Der Guard prüft keine Angriffsmuster und kein allgemeines Anfragelimit in der Fremdsoftware – nur Sperren, Positivliste und gemeldete Ereignisse.

#### Statistik

![Upkeep: Statistik des Schutzes mit Verlauf und Aufschlüsselung](https://raw.githubusercontent.com/KLXM/upkeep/assets/upkeep-protection-stats.png)

Unter Schutz > Statistik (nur Admins) stehen die Zahlen für 24 Stunden, 7, 30 oder 90 Tage: Treffer gesamt, Sperren (zeitweise/dauerhaft), aktuell gesperrte IPs, Selbst-Entsperrungen, nur protokollierte Treffer (auch von fremden Seiten) und abgewiesene Formulare. Dazu ein Verlauf pro Tag bzw. Stunde nach Schweregrad (auch als Tabelle), die Aufschlüsselung nach Art, Schweregrad, Ergebnis und Herkunft der aktuellen Sperren sowie die zehn auffälligsten Adressen. Gezählt werden Treffer (zusammengefasste Ereignisse zählen mehrfach); jede Zeile führt zu den passend gefilterten Ereignissen.

#### Selbst entsperren – und weiter überwacht

![Upkeep: Sperrbildschirm mit Selbst-Entsperrung per ALTCHA](https://raw.githubusercontent.com/KLXM/upkeep/assets/upkeep-block-page.png)

Entsperren heißt nicht, dass eine Adresse nicht mehr überwacht wird.

- Selbst entsperren kann sich nur, wer gerade eine eigene automatische, zeitlich begrenzte Sperre hat. Ohne Sperre gibt es keine Rechenaufgabe und keine Entsperrung.
- Nur die eigene IP, höchstens `ips_unlock_max`-mal in 24 Stunden (bei IPv6 je /64-Netz); `0` schaltet die Selbst-Entsperrung aus. Ist das Limit erreicht, zeigt der Sperrbildschirm keine Rechenaufgabe mehr.
- Nicht selbst aufheben lassen sich manuelle Sperren, dauerhafte Sperren und Sperren ganzer Bereiche.
- Nach dem Entsperren wird die Adresse für `ips_unlock_hours` nur **markiert**. Sie kommt **nicht** auf die Positivliste und wird weiter vollständig geprüft. Jede neue Sperre in dieser Zeit (Muster, Scanner, Häufung, Verzeichnis-Suche, Anfragen-Limit, Formular- und E-Mail-Schutz) lässt sich nicht noch einmal selbst aufheben.
- Die Markierungen stehen unter Schutz > Positivliste in einer eigenen Liste „Selbst entsperrt – weiter überwacht“.
- Einträge aus 3.0.0/3.0.1 (Kategorie `captcha_verified_temp`) werden beim Update zu Markierungen.

#### fail2ban

Sperren können in eine Logdatei im REDAXO-Logordner geschrieben werden (Einstellungen > Schutz). Eine Zeile sieht so aus:

```text
2026-10-18 12:00:00 [REDAXO-IPS] HIGH threat from 203.0.113.7: "suspicious_user_agent" (URI: "/", Pattern: "sqlmap", Action: temporary_block)
```

URI, Muster und Typ stehen in Anführungszeichen; Steuerzeichen, Anführungszeichen und Nicht-ASCII-Zeichen sind maskiert. Verankern Sie den `failregex` trotzdem auf den Zeilenanfang, damit nur die echte Adresse direkt hinter `threat from` zählt:

```ini
[Definition]
failregex = ^(?:\S+ \S+ )?\s*\[REDAXO-IPS\] (?:CRITICAL|HIGH) threat from <HOST>: "
datepattern = {^LN-BEG}%%Y-%%m-%%d %%H:%%M:%%S
```

### Formularschutz (YForm)

Upkeep hängt sich automatisch in alle YForm-Formulare im Frontend ein. Sie müssen kein Feld anlegen; Formulare im Backend bleiben unberührt, Anmeldeformulare (`ycom_auth`) sind standardmäßig ausgenommen. Für Besucher ändert sich nichts – es gibt kein Captcha.

Ebenfalls standardmäßig ausgenommen sind Formulare, die der Code selbst abschickt (`$yform->setObjectparams('send', 1)` bzw. `objparams|send|1`), zum Beispiel Bestätigungslinks für Newsletter oder Double-Opt-in (`ynewsletter_auth`). Sie werden nie angezeigt, also gibt es nichts zu prüfen. Von Besuchern abgeschickte Formulare bleiben geschützt. Beides lässt sich in den Einstellungen ändern (siehe unten).

Geprüft wird unsichtbar und mit Punkten statt fester Regeln:

- Falle (Feld, das nur Bots ausfüllen), signierter Zeitstempel und Mindestzeit fürs Ausfüllen
- unsichtbare Rechenaufgabe (ALTCHA-Proof-of-Work, im Hintergrund vom Browser gelöst; ohne JavaScript nur Punktabzug)
- Verhalten beim Ausfüllen (Tippen, Zeiger, Fokus, nur eingefügt, ferngesteuerter Browser)
- KI-Agenten und Bots (Header `Signature-Agent` nach Web Bot Auth, bekannte Kennungen wie GPTBot, ClaudeBot, PerplexityBot, Headless-Browser, Skript-Werkzeuge)
- Inhalt (Anzahl Links, BBCode, Spam-Wörter aus dem E-Mail-Schutz, optional fremde Schriftsysteme)
- Einsendungen je IP und Zeitfenster

Erreicht eine Einsendung die Schwelle, zeigt YForm eine neutrale Meldung und führt keine Aktionen aus: keine E-Mail, kein Speichern. Eindeutiger Spam wird dem IPS gemeldet. Die Stufe „Streng“ weist zusätzlich KI-Agenten und ferngesteuerte Browser ab.

**Eigene Formulare (ohne YForm)** – etwa in Modulen oder anderen AddOns – nutzen denselben Schutz über zwei Aufrufe:

```php
use KLXM\Upkeep\FormProtection;

// beim Absenden prüfen (vor dem Speichern bzw. Versand)
if ('POST' === rex_request_method()) {
    $check = FormProtection::check('kontakt', [rex_post('name', 'string'), rex_post('nachricht', 'string')]);
    if (!$check['ok']) {
        echo '<p class="error">' . rex_escape($check['message']) . '</p>';
        // nicht speichern, nicht senden
    }
}

// im Formular ausgeben (unsichtbar)
echo '<form method="post">' . FormProtection::fields('kontakt') . ' … </form>';
```

Der zweite Parameter von `check()` sind die eingegebenen Texte für die Inhaltsprüfung. Ist der Formularschutz aus, das
Formular unter „Ausgenommene Formulare“ eingetragen oder tritt ein Fehler auf, liefern beide Aufrufe nichts bzw. `ok`
– das Formular funktioniert dann wie ohne Schutz. Abgewiesene Einsendungen erscheinen wie bei YForm unter
Formulare > Abgewiesen. Ein Beispiel ist KLXM Restricted (Anfrageformular der Dateifreigaben).

Einzelnes Formular ausnehmen:

```php
// im Formular-Code
$yform->setObjectparams('upkeep_spam_protection', 0);
```

```text
// in der Formular-Definition
objparams|upkeep_spam_protection|0
```

Oder unter Einstellungen > Formularschutz:

- **Ausgenommene Formulare:** Formularnamen, eins pro Zeile.
- **Ausgenommene Seiten (URL-Pfade):** z. B. `/service/newsletter/newsletter-bestaetigung/` – gilt für den Pfad und alles darunter, `*` steht für beliebige Zeichen.
- **Ausgenommene Feldtypen und Validierungen:** z. B. `ynewsletter_auth`; vorbelegt mit `ycom_auth`.
- **Selbst abgeschickte Formulare ausnehmen:** standardmäßig an (siehe oben).

Abgewiesene Einsendungen sehen Sie unter Upkeep > Schutz > Formulare.

### Content Security Policy

Schutz > Content Security Policy (nur Admins) legt fest, von wo Seiten Skripte, Stile, Bilder, Videos und Frames laden dürfen – getrennt für **Website** und **Backend**, jeweils im Modus *Aus*, *Nur melden* (Report-Only: nichts wird blockiert, Browser melden Verstöße) oder *Durchsetzen*.

- **Website:** Grundrichtlinie „nur der eigene Server, keine Inline-Skripte“; Inline-Stile per Schalter (Standard an, nötig für Editor-Inhalte). Zusätzliche Quellen je Zeile, z. B. `frame-src https://www.youtube-nocookie.com`. Optional weitere Sicherheits-Header (nosniff, Referrer-Policy, Permissions-Policy). Standard: aus.
  **Nonce:** `script-src` (und `style-src`, wenn Inline-Stile nicht erlaubt sind) nennt die Nonce der Anfrage (`rex_response::getNonce()`). Inline-Code mit `nonce="…"` läuft damit auch beim Durchsetzen; Schalter *Nonce für Skripte und Stile* (Standard an, bei Ganzseiten-Cache ausschalten).
- **Backend:** unverändert die Richtlinie aus 2.x (Schalter in den Empfehlungen = *Durchsetzen*). Sie erlaubt Inline-Skripte, sperrt aber Skripte und Verbindungen zu fremden Servern – AddOns, die z. B. Karten oder CDN-Skripte laden, brauchen eine zusätzliche Quelle. Zum Prüfen *Nur melden* wählen und normal arbeiten.
- **Scanner:** lädt die Seiten der Sitemap (je Bereich eine Auswahl) im Browser des Admins mit der aktuellen Richtlinie als Report-Only. Gilt 2 Stunden nur für diesen Browser (Cookie), Besucher merken nichts. Ergebnis: Verstöße je Direktive und Quelle mit Vorschlag und Knopf *Erlauben*; Inline-Skripte und `eval` werden nie freigegeben, sondern als „im Code beheben“ gemeldet.
  Was der Scanner nicht selbst kann, zeigt er unter **Braucht Ihre Hilfe**: Inhalte nach Klick (Videos, Einwilligung, Einbettungen, Formulare), Anmeldung, Seiten ohne Richtlinie (andere Software, Zwischenspeicher, PHP-Ausgabe vor den Kopfzeilen), andere Domains, Seiten, die nicht im Frame laden. *Öffnen und bedienen* öffnet die Seite mit der Testrichtlinie; Meldungen landen im Scan.
- **Meldungen:** Verstöße aus dem Betrieb (`report-uri`, öffentlicher Endpunkt `rex-api-call=upkeep_csp_report`, nur POST/JSON bis 16 KB, entdoppelt, höchstens 2 MB). Browser-Erweiterungen werden ausgefiltert.

**Quellen von AddOns:** AddOns melden ihre Quellen mit `KLXM\Upkeep\Csp::allow()` an (siehe [Für Entwickler](#für-entwickler)); upkeep zeigt sie unter der Richtlinie bei *Von AddOns ergänzt*. **Consent Kit** (ab 1.17.0) meldet so die Hosts aller aktiven Dienste der Domain – aus dem Code der Dienste, den Vorlagen und den Einbettungs-Domains. Neue Dienste brauchen dadurch auch bei *Durchsetzen* keine Handarbeit; die Einwilligung steuert weiter Consent Kit.

**`'strict-dynamic'`** (Zeile `script-src 'strict-dynamic'` bei den zusätzlichen Quellen) erlaubt Skripten mit Nonce, weitere Skripte nachzuladen – nützlich für Tag Manager, deren nachgeladene Hosts vorher niemand kennt. Browser ignorieren dann aber Hosts und `'self'` in `script-src`: **Jedes** `<script>` der Seite braucht die Nonce, auch eingebundene Dateien im Template. upkeep weist unter der Richtlinie darauf hin (Warnung, wenn die Nonce ausgeschaltet ist).

Empfohlener Ablauf: *Nur melden* → Scanner → Seiten unter „Braucht Ihre Hilfe“ bedienen → Quellen erlauben bzw. Inline-Code auslagern → einige Tage Meldungen beobachten → *Durchsetzen*.

### E-Mail-Schutz

Prüft E-Mails, die im Frontend über PHPMailer verschickt werden: Spam-Wörter, Sperrliste (E-Mail, Domain, IP), Muster gegen Code- und Header-Injection, Versandgrenzen je IP. Geprüft werden nur Inhalte, die aus Besucher-Eingaben stammen – nicht die eigenen E-Mail-Vorlagen. Blockierte E-Mails werden nicht versendet (`send()` liefert `false`), die Seite läuft normal weiter. Listen und Ereignisse: Upkeep > Schutz > E-Mail.

### Empfehlungen

![Upkeep: Empfehlungen mit Priorität und direkten Aktionen](https://raw.githubusercontent.com/KLXM/upkeep/assets/upkeep-advisor.png)

Die Empfehlungen prüfen Live-Modus, PHP-Einstellungen, Versionen, Dateirechte, Datenbank, E-Mail-Versand, HTTPS/HSTS, CSP, Sitzungen und mehr. Geprüft wird nur auf Knopfdruck („Jetzt prüfen“), per Cronjob „Upkeep: Empfehlungen aktualisieren“ oder per Konsole – nie beim bloßen Aufruf einer Seite. Offene Punkte stehen mit Priorität und Begründung in einer Liste. Admins können sie ausblenden (sie erscheinen nach der eingestellten Zeit wieder) oder einzelne Einstellungen direkt übernehmen. Der Bericht lässt sich als JSON herunterladen.

### Speicher

![Upkeep: Speicherbelegung nach Bereichen, größte Dateien und Tabellen](https://raw.githubusercontent.com/KLXM/upkeep/assets/upkeep-storage.png)

Zeigt den Speicherverbrauch der Website als Balken mit Legende: Bilder, Videos, Dokumente, Audio, sonstige Medien, Media-Manager-Cache, Datenbank, Backups, Logs, Cache, System und AddOns – dazu freier Platz (wenn der Server ihn meldet), die größten Dateien und die größten Tabellen. Redakteure sehen die Übersicht, Admins berechnen sie neu und leeren den Media-Manager-Cache. Berechnet wird nur auf Knopfdruck, per Cronjob „Upkeep: Speicherbelegung berechnen“ oder per Konsole.

## Rechte

| Recht | Bereich |
|---|---|
| `upkeep[]` | Übersicht und Speicher |
| `upkeep[maintenance]` | Wartung ein- und ausschalten |
| `upkeep[domains]` | Wartung je Domain |
| `upkeep[domain_mapping]` | Weiterleitungen |
| `upkeep[ips]` | Schutz: Ereignisse, gesperrte IPs, Positivliste, Muster |
| `upkeep[forms]` | Formularschutz einsehen |
| `upkeep[mail_security]` | E-Mail-Schutz |
| `upkeep[advisor]` | Empfehlungen einsehen und prüfen |
| `upkeep[reporting]` | Berichte |

Einstellungen, Backend-Sperre, die Schutz-Statistik, die Content Security Policy und das Übernehmen von Empfehlungen sind Admins vorbehalten.

## Konsole und Cronjobs

```bash
php redaxo/bin/console upkeep:mode frontend on        # frontend|backend, on|off
php redaxo/bin/console upkeep:mode frontend on --until="+2 hours"   # Wartung mit automatischem Ende (--from: geplanter Beginn)
php redaxo/bin/console upkeep:security:scan           # Empfehlungen aktualisieren
php redaxo/bin/console upkeep:storage                 # Speicherübersicht berechnen (--json)
php redaxo/bin/console upkeep:ips:cleanup             # alte IPS-Daten bereinigen
php redaxo/bin/console upkeep:ips:unblock 1.2.3.4        # Notausgang: Sperre aufheben (--allow: dauerhaft auf die Positivliste)
php redaxo/bin/console upkeep:guard:sync              # Guard: Ereignisse übernehmen, Abbild neu schreiben
php redaxo/bin/console upkeep:mail-reporting:send-bundle --interval=3600
```

Cronjob-Typen (AddOn Cronjob): „Upkeep IPS: Bereinigung veralteter Sicherheitsdaten“ (optional mit Aktualisierung der Länder-Datenbank; lädt außerdem wöchentlich die Adresslisten der bekannten CDNs), „Upkeep: Empfehlungen aktualisieren“, „Upkeep: Speicherbelegung berechnen“, „Upkeep Berichte: Sammelbericht und täglichen Statusbericht versenden“ (nötig für Sammelberichte).

## Schnittstellen

Alle Schnittstellen antworten mit JSON. Token und Schlüssel werden mit konstanter Laufzeit verglichen, Fehlversuche werden begrenzt (HTTP 429; bei IPv6 je /64-Netz).

### Wartungs-API

Token unter Einstellungen > Schnittstellen.

```bash
# Status (GET oder POST)
curl -H "Authorization: Bearer <token>" "https://example.org/index.php?rex-api-call=upkeep&action=status"

# Schalten (nur POST): set_frontend, set_backend, set_all_domains, set_domain (mit domain=…)
curl -X POST -H "Authorization: Bearer <token>" -d "action=set_frontend&status=1" "https://example.org/index.php?rex-api-call=upkeep"
```

Alternativ Header `X-Upkeep-Token`. Der Parameter `token` in der Adresse funktioniert noch, ist aber **veraltet** und wird in einer späteren Version entfernt: Adressen mit Token landen in Server-Logs, Verläufen und Referrern. Bitte auf einen der Header umstellen.

### CSP-Meldungen

`POST index.php?rex-api-call=upkeep_csp_report` – Ziel der `report-uri` der Content Security Policy; Browser senden ohne Anmeldung. Nimmt nur JSON bis 16 KB an (höchstens 20 Meldungen je Aufruf), antwortet immer `204` ohne Inhalt. Gleiche Meldungen werden höchstens einmal je Stunde gespeichert, die Liste ist auf 2 MB begrenzt.

### System-Health-API

Einschalten und Schlüssel unter Einstellungen > Schnittstellen. Ohne gültigen Schlüssel antwortet die Schnittstelle nur mit 403.

```bash
curl -H "Authorization: Bearer <schlüssel>" "https://example.org/index.php?rex-api-call=upkeep_system_health"
curl -H "X-Upkeep-Health-Key: <schlüssel>" "https://example.org/index.php?rex-api-call=upkeep_system_health&detailed=1"
curl -H "Authorization: Bearer <schlüssel>" "https://example.org/index.php?rex-api-call=upkeep_system_health&format=text"
```

Datenbank-Zugangsdaten, E-Mail-Adressen und Server-Software werden nicht ausgegeben.

### E-Mail-Schutz-API

`index.php?rex-api-call=upkeep_mail_security&endpoint=…` mit dem Token der Wartungs-API (`Authorization: Bearer`). Endpunkte und Beispiele: [API_MAIL_SECURITY.md](API_MAIL_SECURITY.md).

## Für Entwickler

### Extension Points

| Name | Wann | Inhalt |
|---|---|---|
| `UPKEEP_IPS_THREAT_DETECTED` | IPS erkennt eine Bedrohung | Daten des Ereignisses (IP, URI, Typ, Schwere, Muster) |
| `UPKEEP_MAINTENANCE_CHANGED` | Wartung wird ein- oder ausgeschaltet | Bereich, Status, Auslöser |
| `UPKEEP_SECURITY_SCAN_COMPLETED` | Empfehlungen wurden geprüft | vollständiges Prüfergebnis |
| `UPKEEP_FORM_SPAM_REJECTED` | Formularschutz weist eine Einsendung ab | Formular, Gründe, Punkte |
| `UPKEEP_ALLOWED_PATHS` | Wartung im Frontend | Liste von Pfaden, die trotz Wartung erreichbar bleiben |
| `UPKEEP_IPS_SCANNER_AGENTS` | IPS prüft den User-Agent | Liste der Scanner-Kennungen (ganze Wörter, ohne Groß-/Kleinschreibung) zum Ergänzen oder Entfernen |
| `UPKEEP_CSP_POLICY` | Content Security Policy wird gebaut | Array Direktive => Quellen; Parameter `scope` (`frontend`/`backend`) |

```php
rex_extension::register('UPKEEP_ALLOWED_PATHS', static function (rex_extension_point $ep) {
    $paths = $ep->getSubject();
    $paths[] = '/api/'; // Pfad-Präfix an Pfadgrenzen, relativ zur Installation (/api gibt /api/… frei, nicht /api-x)
    return $paths;
});
```

Scanner-Kennungen ergänzen oder entfernen (z. B. in der `boot.php` des project-AddOns, das vor upkeep geladen wird). Für einen eigenen, erlaubten Scanner ist meist die Positivliste die bessere Wahl:

```php
rex_extension::register('UPKEEP_IPS_SCANNER_AGENTS', static function (rex_extension_point $ep) {
    $agents = $ep->getSubject();
    $agents[] = 'mein-scanner';                                 // ergänzen (mindestens 3 Zeichen)
    return array_values(array_diff($agents, ['qualys']));       // entfernen
});
```

Quellen für die Content Security Policy aus einem AddOn (im `boot.php`), Seiten mit eigener Richtlinie:

```php
if (class_exists(KLXM\Upkeep\Csp::class)) {
    KLXM\Upkeep\Csp::allow('frame-src', 'https://www.youtube-nocookie.com', 'mein_addon');          // Website
    KLXM\Upkeep\Csp::allow('script-src', 'https://cdn.example.org', 'mein_addon', 'backend');     // Backend ('both' = beide)
}
// in einer Antwort mit eigener CSP-Kopfzeile:
KLXM\Upkeep\Csp::skip();
```

Inline-Skripte und -Stile, die erlaubt sein sollen, tragen wie im REDAXO-Kern die Nonce der Anfrage:

```php
echo '<script nonce="' . rex_response::getNonce() . '">…</script>';
```

### Klassen (Auswahl)

- `KLXM\Upkeep\Upkeep::setMaintenance('frontend'|'backend'|'all_domains'|'domain:<name>', bool $active, string $source)`
- `KLXM\Upkeep\ClientIp::get()` – Client-IP unter Berücksichtigung der vertrauenswürdigen Proxys und bekannten CDNs
- `KLXM\Upkeep\ClientIp::isTrustedProxy($ip)` – ist die Adresse ein vertrauenswürdiger Proxy bzw. ein bekanntes CDN?
- `KLXM\Upkeep\IntrusionPrevention::reportExternalThreat(string $type, string $severity, string $details, ?string $ip = null)` – eigene Ereignisse an das IPS melden
- `KLXM\Upkeep\Guard::protect()`, `fail()`, `report()`, `clientIp()` – Schutz für Software außerhalb von REDAXO (ohne REDAXO-Boot, siehe „Externe Anwendungen“)
- `KLXM\Upkeep\FormProtection::getStats(int $days)` / `getRecent(int $limit)`
- `KLXM\Upkeep\Storage::getReport()` / `refresh()`
- `KLXM\Upkeep\SecurityAdvisor::getCachedResults()` / `getRecommendations()`

### Tabellen

`rex_upkeep_domain_mapping`, `rex_upkeep_ips_blocked_ips`, `rex_upkeep_ips_threat_log`, `rex_upkeep_ips_custom_patterns`, `rex_upkeep_ips_default_patterns`, `rex_upkeep_ips_rate_limit`, `rex_upkeep_ips_positivliste`, `rex_upkeep_mail_rate_limit`, `rex_upkeep_mail_badwords`, `rex_upkeep_mail_blocklist`, `rex_upkeep_mail_threat_log`, `rex_upkeep_mail_default_patterns`, `rex_upkeep_form_log`.

Kleine Zähler und Zwischenspeicher (Anmeldeversuche, ALTCHA, Speicherübersicht) liegen als Dateien im Datenordner des AddOns, nicht in `rex_config`.

## Weitere Dokumentation

- [Wartung](MAINTENANCE.md)
- [E-Mail-Schutz](MAIL_SECURITY.md)
- [Empfehlungen](SECURITY_ADVISOR.md)
- [E-Mail-Schutz-API](API_MAIL_SECURITY.md)
- [Änderungen](CHANGELOG.md)

## Lizenz

MIT – siehe [LICENSE](LICENSE). Entwickelt von KLXM Crossmedia.

ALTCHA (MIT) ist im Ordner `assets/vendor/altcha` enthalten.
