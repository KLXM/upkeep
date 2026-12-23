<?php

namespace KLXM\Upkeep;

use rex;
use rex_addon;
use rex_article;
use rex_backend_login;
use rex_clang;
use rex_config;
use rex_dir;
use rex_extension;
use rex_extension_point;
use rex_i18n;
use rex_fragment;
use rex_login;
use rex_logger;
use rex_path;
use rex_response;
use rex_sql;
use rex_url;
use rex_user;
use rex_yrewrite;
use Throwable;

/**
 * Hauptklasse für das Upkeep-AddOn
 * Verwaltet den Wartungsmodus für Frontend und Backend
 */
class Upkeep
{
    /** Fehlversuche für das Wartungspasswort pro IP im Zeitfenster */
    public const PASSWORD_MAX_ATTEMPTS = 5;

    /** Zeitfenster für Fehlversuche (Sekunden) */
    public const PASSWORD_LOCK_SECONDS = 900;

    /** Fehlversuche für das Wartungspasswort über alle Adressen im Zeitfenster */
    public const PASSWORD_GLOBAL_MAX = 50;

    /** Zeitfenster für die globale Obergrenze (Sekunden) */
    public const PASSWORD_GLOBAL_WINDOW = 900;

    private static ?rex_addon $addon = null;

    /** Fehlerzustand des Passwortformulars: null | 'invalid' | 'locked' */
    private static ?string $passwordError = null;

    /**
     * Liefert die Addon-Instanz
     */
    public static function getAddon(): rex_addon
    {
        if (self::$addon === null) {
            $addon = rex_addon::get('upkeep');
            if (!$addon instanceof rex_addon) {
                throw new \RuntimeException('AddOn upkeep is not available.');
            }
            self::$addon = $addon;
        }
        return self::$addon;
    }

    // ------------------------------------------------------------------
    // Zugriffsprüfungen
    // ------------------------------------------------------------------

    /**
     * Prüft, ob die aktuelle Client-IP in der Liste erlaubter IPs steht
     * (Komma, Zeilenumbruch oder Leerzeichen getrennt, CIDR erlaubt).
     */
    public static function isIpAllowed(): bool
    {
        $allowedIps = (string) self::getConfig('allowed_ips', '');
        if ($allowedIps === '') {
            return false;
        }
        return ClientIp::inList(ClientIp::get(), $allowedIps);
    }

    /**
     * Prüft, ob die aktuelle Domain im Wartungsmodus ist
     * Gibt TRUE zurück wenn die Domain gesperrt werden soll
     */
    public static function isDomainInMaintenance(): bool
    {
        $locked = self::lockedDomains();
        if (null === $locked) {
            return true;
        }

        $currentDomain = rex_yrewrite::getCurrentDomain()?->getName();
        if (!$currentDomain || !in_array($currentDomain, self::maintenanceDomains(), true)) {
            return true;
        }

        return in_array($currentDomain, $locked, true);
    }

    /**
     * Namen der YRewrite-Domains, die einzeln gesperrt werden können (ohne „default“).
     *
     * @return list<string>
     */
    public static function maintenanceDomains(): array
    {
        if (!rex_addon::get('yrewrite')->isAvailable()) {
            return [];
        }
        $names = [];
        foreach (rex_yrewrite::getDomains() as $domain) {
            if ('default' !== $domain->getName()) {
                $names[] = $domain->getName();
            }
        }
        return $names;
    }

    /**
     * Umbenannte YRewrite-Domains behalten ihre Auswahl: Die Auswahl ist nach Domain-Namen gespeichert,
     * daher merkt sich upkeep die Namen je Domain-ID und schiebt die Auswahl bei einer Umbenennung mit.
     * Läuft bei Backend-Anfragen; schreibt nur, wenn sich etwas geändert hat.
     */
    public static function syncDomainNames(): void
    {
        if (!rex_addon::get('yrewrite')->isAvailable()) {
            return;
        }
        $current = [];
        foreach (rex_yrewrite::getDomains() as $name => $domain) {
            if ('default' !== $name && $domain->getId()) {
                $current[(int) $domain->getId()] = (string) $name;
            }
        }
        $known = (array) self::getConfig('domain_names', []);
        $known = array_combine(array_map('intval', array_keys($known)), array_map('strval', $known)) ?: [];
        if ($known === $current) {
            return;
        }
        $addon = self::getAddon();
        // ID bekannt, Name anders = umbenannt
        $renamed = array_diff_assoc(array_intersect_key($current, $known), array_intersect_key($known, $current));
        if ([] !== $renamed) {
            $status = (array) self::getConfig('domain_status', []);
            // erst alle alten und neuen Namen entfernen, damit getauschte Namen sich nicht überschreiben
            $moved = array_diff_key($status, array_flip(array_intersect_key($known, $renamed)), array_flip($renamed));
            foreach ($renamed as $id => $newName) {
                if (array_key_exists($known[$id], $status)) {
                    $moved[$newName] = $status[$known[$id]];
                }
            }
            $addon->setConfig('domain_status', $moved);
        }
        $addon->setConfig('domain_names', $current);
    }

    /**
     * Welche Domains die Website-Wartung sperrt: null = alle Domains, sonst die ausgewählten.
     * Alle gelten, wenn „alle Domains“ gewählt ist, es höchstens eine Domain gibt oder keine
     * (noch vorhandene) Domain ausgewählt ist – eine eingeschaltete Wartung sperrt also nie nichts.
     *
     * @return list<string>|null
     */
    public static function lockedDomains(): ?array
    {
        $domains = self::maintenanceDomains();
        if (count($domains) <= 1 || (bool) self::getConfig('all_domains_locked', false)) {
            return null;
        }
        $status = (array) self::getConfig('domain_status', []);
        $locked = array_values(array_filter($domains, static fn (string $name): bool => !empty($status[$name])));
        return [] === $locked || count($locked) === count($domains) ? null : $locked;
    }

    /**
     * Gibt es ein Passwort für die Wartungsseite (Hash oder 2.x-Klartext)?
     */
    public static function hasFrontendPassword(): bool
    {
        if (is_string(self::currentDomainBlock('password'))) {
            return self::frontendPasswordHash() !== '';
        }
        return (string) self::getConfig('frontend_password_hash', '') !== ''
            || (string) self::getConfig('frontend_password', '') !== '';
    }

    /**
     * Setzt das Passwort der Wartungsseite (speichert nur den Hash). Leer = kein Passwort.
     */
    public static function setFrontendPassword(string $plain): void
    {
        $addon = self::getAddon();
        if ($plain === '') {
            $addon->setConfig('frontend_password_hash', '');
        } else {
            $addon->setConfig('frontend_password_hash', password_hash($plain, PASSWORD_DEFAULT));
        }
        $addon->removeConfig('frontend_password');
    }

    /**
     * Prüft, ob der Besucher per Passwort freigeschaltet ist bzw. verarbeitet einen Passwort-POST.
     * Nur POST-Feld "upkeep_password". Fehlversuche sind pro IP begrenzt.
     */
    public static function isPasswordValid(): bool
    {
        if (!self::hasFrontendPassword()) {
            return false;
        }

        if (self::hasValidSessionFlag()) {
            return true;
        }

        if (strtoupper(rex_server('REQUEST_METHOD', 'string', 'GET')) !== 'POST') {
            return false;
        }
        $input = $_POST['upkeep_password'] ?? null;
        if (!is_string($input) || $input === '') {
            return false;
        }
        $input = substr($input, 0, 512);

        $store = new JsonStore('maintenance_attempts', 2000);
        $ipKey = 'pw:' . ClientIp::bucket(ClientIp::get());
        if ((int) $store->get($ipKey, 0) >= self::PASSWORD_MAX_ATTEMPTS) {
            self::$passwordError = 'locked';
            return false;
        }

        // Obergrenze über alle Adressen (verteilte Versuche): Anmeldung vorübergehend aus, normale Fehlermeldung
        $globalKey = 'pw:global:' . intdiv(time(), self::PASSWORD_GLOBAL_WINDOW);
        if ((int) $store->get($globalKey, 0) >= self::PASSWORD_GLOBAL_MAX) {
            self::$passwordError = 'invalid';
            return false;
        }

        if (!self::verifyFrontendPassword($input)) {
            $store->increment($ipKey, self::PASSWORD_LOCK_SECONDS);
            $store->increment($globalKey, self::PASSWORD_GLOBAL_WINDOW);
            self::$passwordError = 'invalid';
            return false;
        }

        $store->delete($ipKey);
        self::authorizeSession(self::passwordSessionToken());
        self::redirectToSelf();
        return true;
    }

    /**
     * Fehlerzustand des Passwortformulars für die Wartungsseite.
     *
     * @return string|null null, 'invalid' oder 'locked'
     */
    public static function getPasswordError(): ?string
    {
        return self::$passwordError;
    }

    /**
     * Prüft das Passwort gegen den Hash; Fallback 2.x-Klartext (wird dann gehasht).
     */
    private static function verifyFrontendPassword(string $input): bool
    {
        $domainHash = self::currentDomainBlock('password');
        if (is_string($domainHash)) {
            return '' !== $domainHash && password_verify($input, $domainHash);
        }
        $hash = (string) self::getConfig('frontend_password_hash', '');
        if ($hash !== '') {
            if (!password_verify($input, $hash)) {
                return false;
            }
            if (password_needs_rehash($hash, PASSWORD_DEFAULT)) {
                self::getAddon()->setConfig('frontend_password_hash', password_hash($input, PASSWORD_DEFAULT));
            }
            return true;
        }

        $legacy = (string) self::getConfig('frontend_password', '');
        if ($legacy !== '' && hash_equals($legacy, $input)) {
            self::setFrontendPassword($input);
            return true;
        }
        return false;
    }

    /**
     * Sitzungsmerkmal, das an den aktuellen Passwort-Hash gebunden ist
     * (Passwortwechsel beendet bestehende Freischaltungen).
     */
    private static function passwordSessionToken(): string
    {
        $hash = self::frontendPasswordHash();
        if ($hash === '') {
            $hash = 'legacy:' . (string) self::getConfig('frontend_password', '');
        }
        return 'pw:' . substr(hash('sha256', 'upkeep-pw|' . $hash), 0, 32);
    }

    private static function bypassSessionToken(): string
    {
        return 'bp:' . substr(hash('sha256', 'upkeep-bp|' . (string) self::getConfig('bypass_secret', '')), 0, 32);
    }

    /**
     * Prüft die Sitzung, ohne eine neue Sitzung für anonyme Besucher zu starten.
     */
    private static function hasValidSessionFlag(): bool
    {
        if (!self::hasSessionCookie()) {
            return false;
        }
        try {
            rex_login::startSession();
        } catch (Throwable $e) {
            rex_logger::logException($e);
            return false;
        }
        $value = rex_session('upkeep_authorized', 'string', '');
        if ($value === '') {
            return false;
        }
        if (self::hasFrontendPassword() && hash_equals(self::passwordSessionToken(), $value)) {
            return true;
        }
        if ((string) self::getConfig('bypass_secret', '') !== '' && hash_equals(self::bypassSessionToken(), $value)) {
            return true;
        }
        return false;
    }

    private static function hasSessionCookie(): bool
    {
        if (PHP_SESSION_ACTIVE === session_status()) {
            return true;
        }
        $name = session_name();
        return $name !== false && isset($_COOKIE[$name]);
    }

    private static function authorizeSession(string $token): void
    {
        try {
            rex_login::startSession();
            if (PHP_SESSION_ACTIVE === session_status()) {
                @session_regenerate_id(true);
            }
            rex_set_session('upkeep_authorized', $token);
        } catch (Throwable $e) {
            rex_logger::logException($e);
        }
    }

    /**
     * Braucht der aktuelle Request eine Session für den Wartungsmodus?
     * Upkeep startet die Session bei Bedarf selbst; die Methode ist nur informativ.
     */
    public static function needsSession(): bool
    {
        if (!rex::isFrontend() || !self::getConfig('frontend_active', false)) {
            return false;
        }
        if (self::hasSessionCookie()) {
            return true;
        }
        if (strtoupper(rex_server('REQUEST_METHOD', 'string', 'GET')) === 'POST' && isset($_POST['upkeep_password'])) {
            return true;
        }
        $key = (string) self::getConfig('bypass_param_key', 'access');
        return $key !== '' && isset($_GET[$key]);
    }

    /**
     * Gültiger Umgehungs-Parameter? ?<bypass_param_key>=<bypass_secret>
     */
    private static function isBypassParamValid(): bool
    {
        if (!self::getConfig('allow_bypass_param', 0)) {
            return false;
        }
        $key = (string) self::getConfig('bypass_param_key', 'access');
        $secret = (string) self::getConfig('bypass_secret', '');
        if ($key === '' || $secret === '' || strlen($secret) < 16) {
            return false;
        }
        $value = $_GET[$key] ?? $_POST[$key] ?? null;
        return is_string($value) && $value !== '' && hash_equals($secret, $value);
    }

    /**
     * Geheimer Wert für den Umgehungs-Link (wird bei Bedarf erzeugt).
     */
    public static function getBypassSecret(bool $generate = true): string
    {
        $secret = (string) self::getConfig('bypass_secret', '');
        if ($secret === '' && $generate) {
            $secret = self::regenerateBypassSecret();
        }
        return $secret;
    }

    /**
     * Erzeugt einen neuen geheimen Wert (alte Links und Freischaltungen werden ungültig).
     */
    public static function regenerateBypassSecret(): string
    {
        $secret = bin2hex(random_bytes(16));
        self::getAddon()->setConfig('bypass_secret', $secret);
        return $secret;
    }

    /**
     * Fertiger Umgehungs-Link für die Startseite (oder null, wenn deaktiviert).
     */
    public static function getBypassUrl(?string $baseUrl = null): ?string
    {
        if (!self::getConfig('allow_bypass_param', 0)) {
            return null;
        }
        return self::buildBypassUrl($baseUrl ?? rex::getServer());
    }

    /** Link mit dem geheimen Wert für eine Basisadresse (ohne Prüfung, ob der Link eingeschaltet ist); null ohne Wert */
    public static function buildBypassUrl(string $baseUrl): ?string
    {
        $key = (string) self::getConfig('bypass_param_key', 'access');
        $secret = self::getBypassSecret(false);
        if ($key === '' || $secret === '') {
            return null;
        }
        $baseUrl = rtrim($baseUrl, '/') . '/';
        return $baseUrl . '?' . rawurlencode($key) . '=' . rawurlencode($secret);
    }

    /**
     * Umgehungs-Links je Domain: Die Freischaltung gilt je Domain (eigene Sitzung), daher braucht jede
     * gesperrte Domain ihren eigenen Link. Ohne YRewrite bzw. ohne Domains: ein Link für die Installation.
     *
     * @param bool $onlyLocked nur Domains, für die die Website-Wartung gilt
     * @param bool $requireEnabled leer, solange der Link in den Einstellungen ausgeschaltet ist
     * @return array<string, string> Domain-Name => Link
     */
    public static function getBypassUrls(bool $onlyLocked = true, bool $requireEnabled = true): array
    {
        if ($requireEnabled && !self::getConfig('allow_bypass_param', 0)) {
            return [];
        }
        $locked = $onlyLocked ? self::lockedDomains() : null;
        $urls = [];
        if (rex_addon::get('yrewrite')->isAvailable()) {
            foreach (rex_yrewrite::getDomains() as $name => $domain) {
                if ('default' !== $name && (null === $locked || in_array($name, $locked, true))
                    && null !== ($url = self::buildBypassUrl((string) $domain->getUrl()))) {
                    $urls[$name] = $url;
                }
            }
        }
        if ([] === $urls && null !== ($url = self::buildBypassUrl(rex::getServer()))) {
            $urls[(string) (parse_url(rex::getServer(), PHP_URL_HOST) ?: rex::getServer())] = $url;
        }
        return $urls;
    }

    /**
     * Prüft, ob der aktuelle Benutzer angemeldet ist und Zugriff haben soll
     */
    public static function isUserAllowed(): bool
    {
        if (!self::getConfig('bypass_logged_in', true)) {
            return false;
        }
        // Ohne Session-Cookie kann es keinen Backend-Login geben (keine neue Session starten)
        if (!self::hasSessionCookie()) {
            return false;
        }
        rex_backend_login::createUser();
        return rex::getUser() instanceof rex_user;
    }

    /** Ist die Wartung als Funktion eingeschaltet (Einstellungen > Allgemein > Funktionen)? */
    public static function isModuleActive(): bool
    {
        return (bool) self::getConfig('maintenance_active', 1);
    }

    /**
     * Prüft, ob Frontend-Zugriff erlaubt ist oder gesperrt werden soll
     */
    public static function checkFrontend(): void
    {
        try {
            if (!self::isModuleActive()) {
                return;
            }
            self::applySchedule();
            if (!self::getConfig('frontend_active', false)) {
                return;
            }
            if (!self::isDomainInMaintenance()) {
                return;
            }

            if (self::hasValidSessionFlag()) {
                self::showBypassNotice();
                return;
            }

            if (self::isBypassParamValid()) {
                self::authorizeSession(self::bypassSessionToken());
                self::showBypassNotice();
                return;
            }

            // API-Aufrufe mit eigener Token-/Schlüsselprüfung erlauben
            $apiCall = rex_request('rex-api-call', 'string', '');
            if (in_array($apiCall, ['upkeep', 'upkeep_system_health', 'upkeep_mail_security'], true)) {
                return;
            }

            if (self::isIpAllowed() || self::isPasswordValid() || self::isUserAllowed()) {
                self::showBypassNotice();
                return;
            }

            if (self::isAllowedPath()) {
                return;
            }
        } catch (Throwable $e) {
            // Fehler in der Prüfung: Seite bleibt erreichbar, Fehler wird geloggt (fail open)
            rex_logger::logException($e);
            return;
        }

        self::sendMaintenancePage();
    }

    /**
     * Wer trotz Wartung auf die Website kommt (Login, IP, Passwort, Link), sieht einen kleinen Hinweis,
     * damit die Sperre nicht vergessen wird. Ohne Skript, schließbar, abschaltbar (frontend_bypass_notice).
     */
    private static function showBypassNotice(): void
    {
        if (!self::getConfig('frontend_bypass_notice', 1) || '' !== rex_request('rex-api-call', 'string', '')) {
            return;
        }
        rex_extension::register('OUTPUT_FILTER', static function (rex_extension_point $ep) {
            $html = (string) $ep->getSubject();
            if (!str_contains($html, '</body>')) {
                return $html;
            }
            $nonce = rex_response::getNonce();
            $bar = '<style nonce="' . rex_escape($nonce) . '">'
                . '#upkeep-bypass-close{position:absolute;opacity:0;pointer-events:none}'
                . '#upkeep-bypass-close:checked+.upkeep-bypass{display:none}'
                . '.upkeep-bypass{position:fixed;left:12px;bottom:12px;z-index:2147483000;max-width:calc(100vw - 24px);display:flex;gap:10px;align-items:center;'
                . 'padding:8px 12px;border-radius:8px;background:#c33534;color:#fff;font:600 13px/1.4 system-ui,sans-serif;box-shadow:0 4px 14px rgba(0,0,0,.25)}'
                . '.upkeep-bypass label{margin:0;cursor:pointer;font-size:18px;line-height:1;opacity:.85}'
                . '</style>'
                . '<input type="checkbox" id="upkeep-bypass-close" aria-hidden="true" tabindex="-1">'
                . '<div class="upkeep-bypass" role="status"><span>' . rex_escape(rex_i18n::rawMsg('upkeep_frontend_bypass_notice')) . '</span>'
                . '<label for="upkeep-bypass-close" title="' . rex_escape(rex_i18n::rawMsg('upkeep_backend_notice_close')) . '">&times;</label></div>';
            $pos = strripos($html, '</body>');
            return substr($html, 0, $pos) . $bar . substr($html, $pos);
        }, rex_extension::LATE);
    }

    /**
     * Pfade, die per Extension Point UPKEEP_ALLOWED_PATHS freigegeben sind.
     * Vergleich nur mit dem Pfad (ohne Query), Präfix-Vergleich, relativ zur Installation.
     */
    private static function isAllowedPath(): bool
    {
        $path = rawurldecode((string) (parse_url(rex_server('REQUEST_URI', 'string', '/'), PHP_URL_PATH) ?? '/'));
        if (str_contains($path, '..')) {
            return false;
        }

        // Im Backend gewählte Artikel (z. B. Impressum, Datenschutz): genauer Vergleich mit ihrer Adresse
        foreach (self::allowedArticleUrls() as $url) {
            if (rtrim($url['path'], '/') === rtrim($path, '/')
                && (null === $url['host'] || strcasecmp($url['host'], (string) rex_server('HTTP_HOST', 'string', '')) === 0)) {
                return true;
            }
        }

        $configured = preg_split('/\R/', (string) self::getConfig('allowed_paths', '')) ?: [];
        /** @var mixed $fromExtensions Rückgabe fremder Extensions, daher geprüft */
        $fromExtensions = rex_extension::registerPoint(new rex_extension_point('UPKEEP_ALLOWED_PATHS', []));
        /** @var list<mixed> $allowedPathsList */
        $allowedPathsList = array_merge(is_array($fromExtensions) ? array_values($fromExtensions) : [], $configured);
        if ($allowedPathsList === []) {
            return false;
        }

        $base = rtrim((string) (parse_url(rex_url::frontend(), PHP_URL_PATH) ?? '/'), '/');
        $relative = ($base !== '' && str_starts_with($path, $base . '/')) ? substr($path, strlen($base)) : $path;

        foreach ($allowedPathsList as $allowed) {
            if (!is_string($allowed) || trim($allowed) === '') {
                continue;
            }
            $allowed = '/' . ltrim(trim($allowed), '/');
            if (self::pathHasPrefix($relative, $allowed) || self::pathHasPrefix($path, $allowed)) {
                return true;
            }
        }
        return false;
    }

    /** Felder der Gestaltung, die je Domain abweichen dürfen */
    public const PAGE_DESIGN_KEYS = ['page_logo', 'page_primary_color', 'page_bg_color', 'page_bg_image', 'page_contact'];

    /** Bereiche, die eine Domain abweichend von allen Domains einstellen kann */
    public const DOMAIN_BLOCKS = ['texts', 'design', 'http', 'password'];

    /**
     * Abweichende Einstellungen je YRewrite-Domain, nach Domain-ID (bleibt beim Umbenennen erhalten).
     * Je Domain: 'own' (Liste der eigenen Bereiche) und deren Werte: 'texts' (Sprache => title/message),
     * 'design' (PAGE_DESIGN_KEYS), 'http' (http_status_code, retry_after, silent_mode), 'password_hash'.
     *
     * @return array<int, array<string, mixed>>
     */
    public static function domainSettings(): array
    {
        $raw = json_decode((string) self::getConfig('maintenance_domains', '{}'), true);
        $result = [];
        foreach (is_array($raw) ? $raw : [] as $id => $values) {
            if ((int) $id > 0 && is_array($values)) {
                $values['own'] = array_values(array_intersect(self::DOMAIN_BLOCKS, (array) ($values['own'] ?? [])));
                $result[(int) $id] = $values;
            }
        }
        return $result;
    }

    /**
     * Eigener Bereich der aktuellen Domain, falls sie ihn abweichend eingestellt hat, sonst null.
     *
     * @return array<string, mixed>|string|null
     */
    private static function currentDomainBlock(string $block): array|string|null
    {
        static $id = null;
        if (null === $id) {
            $id = rex_addon::get('yrewrite')->isAvailable() ? (int) rex_yrewrite::getCurrentDomain()?->getId() : 0;
        }
        $settings = self::domainSettings()[$id] ?? null;
        if (null === $settings || !in_array($block, $settings['own'], true)) {
            return null;
        }
        return 'password' === $block ? (string) ($settings['password_hash'] ?? '') : (array) ($settings[$block] ?? []);
    }

    /**
     * Gestaltung der Wartungsseite für die aktuelle Domain: gemeinsame Werte, überschrieben von denen der Domain.
     *
     * @return array<string, string>
     */
    public static function pageDesign(): array
    {
        $design = [];
        foreach (self::PAGE_DESIGN_KEYS as $key) {
            $design[$key] = (string) self::getConfig($key, '');
        }
        $own = self::currentDomainBlock('design');
        foreach (is_array($own) ? $own : [] as $key => $value) {
            if (in_array($key, self::PAGE_DESIGN_KEYS, true) && '' !== trim((string) $value)) {
                $design[$key] = (string) $value;
            }
        }
        return $design;
    }

    /**
     * Texte der aktuellen Domain je Sprache (nur gefüllte Felder), z. B. ['de' => ['title' => …, 'message' => …]].
     *
     * @return array<string, array<string, string>>
     */
    public static function domainTexts(): array
    {
        $own = self::currentDomainBlock('texts');
        return is_array($own) ? array_filter(array_map(static fn ($t) => array_filter(array_map('strval', (array) $t), static fn (string $v) => '' !== trim($v)), $own)) : [];
    }

    /**
     * Antwort an Suchmaschinen für die aktuelle Domain.
     *
     * @return array{code: int, retry_after: int, silent: bool}
     */
    public static function httpSettings(): array
    {
        $http = [
            'code' => (int) self::getConfig('http_status_code', 503),
            'retry_after' => (int) self::getConfig('retry_after', 0),
            'silent' => (bool) self::getConfig('silent_mode', false),
        ];
        $own = self::currentDomainBlock('http');
        if (is_array($own)) {
            $http = [
                'code' => (int) ($own['http_status_code'] ?? $http['code']),
                'retry_after' => (int) ($own['retry_after'] ?? $http['retry_after']),
                'silent' => (bool) ($own['silent_mode'] ?? $http['silent']),
            ];
        }
        if ($http['code'] < 200 || $http['code'] > 599) {
            $http['code'] = 503;
        }
        return $http;
    }

    /** Passwort-Hash der Wartungsseite: eigenes Passwort der aktuellen Domain, sonst das gemeinsame */
    private static function frontendPasswordHash(): string
    {
        $own = self::currentDomainBlock('password');
        return is_string($own) ? $own : (string) self::getConfig('frontend_password_hash', '');
    }

    /** @return list<int> IDs der Artikel, die während der Wartung erreichbar bleiben */
    public static function allowedArticleIds(): array
    {
        $ids = array_map('intval', explode(',', (string) self::getConfig('allowed_articles', '')));
        return array_values(array_unique(array_filter($ids, static fn (int $id) => $id > 0)));
    }

    /**
     * Adressen der freigegebenen Artikel in allen Sprachen.
     *
     * @return list<array{path: string, host: ?string}>
     */
    private static function allowedArticleUrls(): array
    {
        $urls = [];
        foreach (self::allowedArticleIds() as $id) {
            foreach (rex_clang::getAllIds(true) as $clangId) {
                $article = rex_article::get($id, $clangId);
                if (!$article instanceof rex_article || !$article->isOnline()) {
                    continue;
                }
                $url = $article->getUrl();
                $urls[] = [
                    'path' => rawurldecode((string) (parse_url($url, PHP_URL_PATH) ?? '/')),
                    'host' => parse_url($url, PHP_URL_HOST) ?: null,
                ];
            }
        }
        return $urls;
    }

    /**
     * Links auf die freigegebenen Artikel für die Wartungsseite (aktuelle Sprache, aktuelle Domain).
     *
     * @return list<array{name: string, url: string}>
     */
    public static function allowedArticleLinks(): array
    {
        $clangId = rex_clang::getCurrentId();
        $currentDomain = rex_addon::get('yrewrite')->isAvailable() ? rex_yrewrite::getCurrentDomain()?->getName() : null;
        $links = [];
        foreach (self::allowedArticleIds() as $id) {
            $article = rex_article::get($id, $clangId) ?? rex_article::get($id);
            if (!$article instanceof rex_article || !$article->isOnline()) {
                continue;
            }
            if (null !== $currentDomain && 'default' !== $currentDomain) {
                $domain = rex_yrewrite::getDomainByArticleId($id, $article->getClangId());
                if (null !== $domain && 'default' !== $domain->getName() && $domain->getName() !== $currentDomain) {
                    continue;
                }
            }
            $links[] = ['name' => $article->getName(), 'url' => $article->getUrl()];
        }
        return $links;
    }

    /**
     * Präfix-Vergleich nur an Pfadgrenzen: /media erlaubt /media und /media/…, aber nicht /media-x.
     */
    private static function pathHasPrefix(string $path, string $prefix): bool
    {
        if ($prefix === '/' || str_ends_with($prefix, '/')) {
            return str_starts_with($path, $prefix);
        }
        return $path === $prefix || str_starts_with($path, $prefix . '/');
    }

    /**
     * Vorschau der Wartungsseite für das Backend (Status 200, mit Hinweis „Vorschau“), auch wenn die Wartung aus ist.
     */
    public static function previewMaintenancePage(): never
    {
        self::sendMaintenancePage(true);
    }

    private static function sendMaintenancePage(bool $preview = false): never
    {
        $http = self::httpSettings();
        $httpStatusCode = $preview ? 200 : $http['code'];

        rex_response::cleanOutputBuffers();
        if (!headers_sent()) {
            http_response_code($httpStatusCode);
            // Geplantes Ende: Suchmaschinen und Clients genau bis dahin vertrösten
            $end = self::getSchedule()['end'];
            $retryAfter = $end > time() ? $end - time() : $http['retry_after'];
            if ($retryAfter > 0 && !$preview) {
                header('Retry-After: ' . $retryAfter);
            }
            header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
            header('X-Robots-Tag: noindex, nofollow');
            header('X-Content-Type-Options: nosniff');
            header('X-Frame-Options: SAMEORIGIN');
            header('Content-Type: text/html; charset=utf-8');
        }

        if ($http['silent'] && !$preview) {
            exit;
        }

        $fragment = new rex_fragment();
        $fragment->setVar('preview', $preview, false);
        echo $fragment->parse('upkeep/frontend.php');
        exit;
    }

    /**
     * Nach erfolgreichem Passwort-POST auf dieselbe URL per GET weiterleiten (PRG).
     */
    private static function redirectToSelf(): void
    {
        if (headers_sent()) {
            return;
        }
        $uri = rex_server('REQUEST_URI', 'string', '/');
        if ($uri === '' || $uri[0] !== '/' || str_starts_with($uri, '//')) {
            $uri = '/';
        }
        rex_response::cleanOutputBuffers();
        header('Cache-Control: no-store');
        header('Location: ' . str_replace(["\r", "\n"], '', $uri), true, 303);
        exit;
    }

    /**
     * Prüft, ob Backend-Zugriff erlaubt ist oder gesperrt werden soll
     */
    public static function checkBackend(): void
    {
        if (!self::isModuleActive()) {
            return;
        }
        self::applySchedule();
        if (!self::getConfig('backend_active', false)) {
            return;
        }

        $user = rex::getUser();
        if ($user instanceof rex_user && $user->isAdmin()) {
            return;
        }

        $impersonator = rex::getImpersonator();
        if ($impersonator instanceof rex_user && $impersonator->isAdmin()) {
            return;
        }

        $httpStatusCode = (int) self::getConfig('http_status_code', rex_response::HTTP_SERVICE_UNAVAILABLE);
        if ($httpStatusCode < 200 || $httpStatusCode > 599) {
            $httpStatusCode = 503;
        }
        rex_response::cleanOutputBuffers();
        if (!headers_sent()) {
            http_response_code($httpStatusCode);
            $retryAfter = (int) self::getConfig('retry_after', 0);
            if ($retryAfter > 0) {
                header('Retry-After: ' . $retryAfter);
            }
            header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
            header('Content-Type: text/html; charset=utf-8');
        }

        $fragment = new rex_fragment();
        echo $fragment->parse('upkeep/backend.php');
        exit;
    }

    /**
     * Eigener Text der Backend-Meldung (Einstellungen > Wartung), sonst der Standardtext.
     */
    public static function getBackendMessage(): string
    {
        $text = trim((string) self::getConfig('backend_message', ''));
        return '' !== $text ? $text : rex_i18n::rawMsg('upkeep_backend_maintenance_message');
    }

    /**
     * Hinweisbalken im Backend (schließbar): Admins sehen eine laufende Backend-Sperre,
     * alle sehen eine geplante Backend-Wartung. null = kein Hinweis.
     *
     * @return array{type: 'active'|'planned', text: string, key: string}|null
     */
    public static function getBackendNotice(): ?array
    {
        if (!self::isModuleActive()) {
            return null;
        }
        $schedule = self::getSchedule('backend');
        $format = static fn (int $ts): string => date('d.m.Y H:i', $ts);
        $message = trim((string) self::getConfig('backend_message', ''));
        if (self::getConfig('backend_active', false)) {
            $text = rex_i18n::rawMsg('upkeep_backend_notice_active')
                . ($schedule['end'] > 0 ? ' ' . rex_i18n::rawMsg('upkeep_backend_notice_until', $format($schedule['end'])) : '');
            $type = 'active';
        } elseif ($schedule['start'] > time()) {
            $text = rex_i18n::rawMsg('upkeep_backend_notice_planned', $format($schedule['start']))
                . ($schedule['end'] > 0 ? ' ' . rex_i18n::rawMsg('upkeep_backend_notice_until', $format($schedule['end'])) : '')
                . ('' !== $message ? ' ' . $message : '');
            $type = 'planned';
        } else {
            return null;
        }
        return ['type' => $type, 'text' => $text, 'key' => substr(md5($type . '|' . $text), 0, 12)];
    }

    // ------------------------------------------------------------------
    // Zeitplan für die Website-Wartung
    // ------------------------------------------------------------------

    /**
     * Geplanter Beginn und geplantes Ende der Wartung (Unix-Zeit, 0 = nicht gesetzt).
     *
     * @param 'frontend'|'backend' $area
     * @return array{start: int, end: int}
     */
    public static function getSchedule(string $area = 'frontend'): array
    {
        [$startKey, $endKey] = self::scheduleKeys($area);
        return [
            'start' => max(0, (int) self::getConfig($startKey, 0)),
            'end' => max(0, (int) self::getConfig($endKey, 0)),
        ];
    }

    /**
     * Setzt den Zeitplan. Ein Beginn in der Vergangenheit schaltet sofort ein.
     *
     * @param 'frontend'|'backend' $area
     * @return string|null Fehlercode (end_past, end_before_start) oder null
     */
    public static function setSchedule(int $start, int $end, string $source = 'backend', string $area = 'frontend'): ?string
    {
        $now = time();
        if ($end > 0 && $end <= $now) {
            return 'end_past';
        }
        if ($start > 0 && $end > 0 && $end <= $start) {
            return 'end_before_start';
        }
        [$startKey, $endKey] = self::scheduleKeys($area);
        $addon = self::getAddon();
        $addon->setConfig($startKey, max(0, $start));
        $addon->setConfig($endKey, max(0, $end));
        self::applySchedule($source);
        return null;
    }

    /** @return array{0: string, 1: string} Konfigurationsschlüssel für Beginn und Ende */
    private static function scheduleKeys(string $area): array
    {
        return 'backend' === $area
            ? ['maintenance_backend_start_at', 'maintenance_backend_end_at']
            : ['maintenance_start_at', 'maintenance_end_at'];
    }

    /**
     * Schaltet Website- und Backend-Wartung nach Zeitplan ein bzw. aus. Läuft bei jeder Anfrage
     * (vier Konfigurationswerte, kein Datenbankzugriff), bis ein Zeitpunkt erreicht ist.
     */
    public static function applySchedule(string $source = 'schedule'): void
    {
        $now = time();
        $due = static function () use ($now): bool {
            foreach (['frontend', 'backend'] as $area) {
                $schedule = self::getSchedule($area);
                if (($schedule['start'] > 0 && $schedule['start'] <= $now) || ($schedule['end'] > 0 && $schedule['end'] <= $now)) {
                    return true;
                }
            }
            return false;
        };
        if (!$due()) {
            return;
        }

        // Nur eine Anfrage schaltet um (sonst mehrfache Benachrichtigungen bei gleichzeitigen Aufrufen)
        $lockFile = rex_path::addonData('upkeep', 'store/schedule.lock');
        $handle = null;
        try {
            if (!is_dir(dirname($lockFile))) {
                rex_dir::create(dirname($lockFile));
            }
            $handle = @fopen($lockFile, 'c');
            if ($handle === false || !flock($handle, LOCK_EX | LOCK_NB)) {
                return;
            }
            // Stand anderer Anfragen übernehmen; eigene, noch offene Änderungen vorher sichern
            rex_config::save();
            rex_config::refresh();
            $addon = self::getAddon();

            foreach (['frontend', 'backend'] as $area) {
                $schedule = self::getSchedule($area);
                [$startKey, $endKey] = self::scheduleKeys($area);
                $startDue = $schedule['start'] > 0 && $schedule['start'] <= $now;
                $endDue = $schedule['end'] > 0 && $schedule['end'] <= $now;
                if ($startDue) {
                    $addon->setConfig($startKey, 0);
                    // Zeitfenster schon ganz vorbei (keine Anfrage dazwischen): nicht mehr einschalten
                    if (!$endDue) {
                        self::setMaintenance($area, true, $source);
                    }
                }
                if ($endDue) {
                    $addon->setConfig($endKey, 0);
                    if (!$startDue) {
                        self::setMaintenance($area, false, $source);
                    }
                }
            }
            rex_config::save();
        } catch (Throwable $e) {
            rex_logger::logException($e);
        } finally {
            if (is_resource($handle)) {
                flock($handle, LOCK_UN);
                fclose($handle);
            }
        }
    }

    // ------------------------------------------------------------------
    // Wartungsstatus setzen
    // ------------------------------------------------------------------

    /**
     * Setzt einen Wartungsstatus und löst bei Änderung UPKEEP_MAINTENANCE_CHANGED aus.
     *
     * @param string $area 'frontend', 'backend', 'all_domains' oder 'domain:<name>'
     * @param string $source z. B. 'backend', 'api', 'console', 'cronjob'
     * @return bool true, wenn sich der Status geändert hat
     */
    public static function setMaintenance(string $area, bool $active, string $source = 'backend'): bool
    {
        $addon = self::getAddon();

        if (str_starts_with($area, 'domain:')) {
            $domain = substr($area, 7);
            if ($domain === '') {
                return false;
            }
            $status = (array) $addon->getConfig('domain_status', []);
            $previous = !empty($status[$domain]);
            if ($previous === $active) {
                return false;
            }
            $status[$domain] = $active ? 1 : 0;
            $addon->setConfig('domain_status', $status);
        } else {
            $key = match ($area) {
                'frontend' => 'frontend_active',
                'backend' => 'backend_active',
                'all_domains' => 'all_domains_locked',
                default => null,
            };
            if ($key === null) {
                return false;
            }
            $previous = (bool) $addon->getConfig($key, false);
            if ($previous === $active) {
                return false;
            }
            $addon->setConfig($key, $active ? 1 : 0);
            // Website-Wartung beendet: ein noch offenes geplantes Ende ist erledigt
            if (in_array($area, ['frontend', 'backend'], true) && !$active && 'schedule' !== $source) {
                $addon->setConfig(self::scheduleKeys($area)[1], 0);
            }
        }

        self::fireMaintenanceChanged($area, $active, $source);
        return true;
    }

    /**
     * Löst den Extension Point UPKEEP_MAINTENANCE_CHANGED aus (auch für Seiten, die Formulare
     * über rex_config_form speichern und den Wechsel selbst erkennen).
     */
    public static function fireMaintenanceChanged(string $area, bool $active, string $source = 'backend'): void
    {
        $user = rex::getUser();
        $data = [
            'type' => $area,
            'status' => $active,
            'source' => $source,
            'timestamp' => time(),
            'user' => $user instanceof rex_user ? $user->getLogin() : ($source === 'console' ? 'console' : 'System'),
            'ip' => PHP_SAPI === 'cli' ? '' : ClientIp::get(),
            'config' => [
                'allowed_ips' => (string) self::getConfig('allowed_ips', ''),
                'bypass_key' => (bool) self::getConfig('allow_bypass_param', 0),
                'multilang' => (bool) self::getConfig('multilanguage_enabled', 0),
            ],
        ];
        try {
            rex_extension::registerPoint(new rex_extension_point('UPKEEP_MAINTENANCE_CHANGED', $data));
        } catch (Throwable $e) {
            rex_logger::logException($e);
        }
    }

    // ------------------------------------------------------------------
    // Backend-Navigation
    // ------------------------------------------------------------------

    /**
     * Konfiguriert die Module-Seiten (3.0: Seiten bleiben sichtbar; 2.x-Menüschalter
     * werden nur berücksichtigt, solange sie noch existieren)
     */
    public static function configureModulePages(): void
    {
        $addon = self::getAddon();
        $page = $addon->getProperty('page');

        if (!$page || !isset($page['subpages'])) {
            return;
        }

        $map = [
            'security_advisor_enabled' => 'security_advisor',
            'mail_security_enabled' => 'mail_security',
            'reporting_enabled' => 'reporting',
            'ips_enabled' => 'ips',
        ];
        foreach ($map as $key => $subpage) {
            if ($addon->hasConfig($key) && !$addon->getConfig($key) && isset($page['subpages'][$subpage])) {
                unset($page['subpages'][$subpage]);
            }
        }

        $addon->setProperty('page', $page);
    }

    /**
     * Setzt Statusindikator im Backend-Menü (Texte escaped, Zahlen gecacht)
     */
    public static function setStatusIndicator(): void
    {
        $addon = self::getAddon();
        $page = $addon->getProperty('page');
        if (!is_array($page) || !isset($page['title'])) {
            return;
        }

        $badge = static fn (string $letter, string $title, string $modifier = ''): string => ' <span class="upkeep-nav-indicator' . ($modifier !== '' ? ' upkeep-nav-indicator--' . $modifier : '') . '" title="' . rex_escape($title) . '">' . rex_escape($letter) . '</span>';

        if (self::getConfig('backend_active', false)) {
            $page['title'] .= $badge('B', $addon->i18n('upkeep_indicator_backend'), 'danger');
        }
        if (self::getConfig('frontend_active', false)) {
            $page['title'] .= $badge('F', $addon->i18n('upkeep_indicator_frontend'), 'warning');
        }
        if (self::getConfig('domain_mapping_active', false)) {
            $page['title'] .= $badge('R', $addon->i18n('upkeep_indicator_domains'));
        }
        if (self::getConfig('mail_security_active', false)) {
            $page['title'] .= $badge('E', $addon->i18n('upkeep_indicator_mail_security'));
        }

        if (self::getConfig('ips_active', false)) {
            $tooltip = $addon->i18n('upkeep_indicator_security');
            $stats = IntrusionPrevention::getIndicatorStats();
            if ($stats['threats_today'] > 0) {
                $tooltip .= ' - ' . $addon->i18n('upkeep_indicator_threats_today', (string) $stats['threats_today']);
            }
            if ($stats['blocked_ips'] > 0) {
                $tooltip .= ' - ' . $addon->i18n('upkeep_indicator_blocked_ips', (string) $stats['blocked_ips']);
            }
            $page['title'] .= $badge('I', $tooltip);
        }

        $addon->setProperty('page', $page);
    }

    // ------------------------------------------------------------------
    // Domain-Mapping (Weiterleitungen)
    // ------------------------------------------------------------------

    /**
     * Prüft Domain-Mapping und führt Redirects durch (eine Abfrage pro Request)
     */
    public static function checkDomainMapping(): void
    {
        try {
            if (!rex::isFrontend() || !self::getConfig('domain_mapping_active', false)) {
                return;
            }

            $currentDomain = strtolower(rex_server('HTTP_HOST', 'string', ''));
            $currentDomain = preg_replace('/:\d+$/', '', $currentDomain) ?? '';
            $currentUri = rex_server('REQUEST_URI', 'string', '');
            $currentPath = (string) (parse_url($currentUri, PHP_URL_PATH) ?? '');

            if ($currentDomain === '' || !preg_match('/^[a-z0-9.\-]+$/', $currentDomain)) {
                return;
            }

            $domainsToCheck = [$currentDomain];
            $domainsToCheck[] = str_starts_with($currentDomain, 'www.') ? substr($currentDomain, 4) : 'www.' . $currentDomain;

            $additional = [];
            foreach ($domainsToCheck as $domain) {
                if (function_exists('idn_to_utf8') && str_contains($domain, 'xn--')) {
                    $unicode = idn_to_utf8($domain, IDNA_DEFAULT, INTL_IDNA_VARIANT_UTS46);
                    if ($unicode !== false && $unicode !== $domain) {
                        $additional[] = $unicode;
                    }
                }
            }
            $domainsToCheck = array_values(array_unique(array_merge($domainsToCheck, $additional)));

            $placeholders = implode(',', array_fill(0, count($domainsToCheck), '?'));
            $sql = rex_sql::factory();
            $rows = $sql->getArray(
                'SELECT source_domain, source_path, target_url, redirect_code, is_wildcard FROM ' . rex::getTable('upkeep_domain_mapping')
                . ' WHERE source_domain IN (' . $placeholders . ') AND status = 1 ORDER BY id',
                $domainsToCheck,
            );
            if ($rows === []) {
                return;
            }

            // 1. Exakte Domain-Mappings (ohne Pfad) in Reihenfolge der Domain-Varianten
            foreach ($domainsToCheck as $domain) {
                foreach ($rows as $row) {
                    if ($row['source_domain'] === $domain && ((string) $row['source_path']) === '') {
                        self::performRedirect((string) $row['target_url'], (int) $row['redirect_code']);
                    }
                }
            }

            // 2. Pfad-Mappings, längster Pfad zuerst
            $pathRows = array_values(array_filter($rows, static fn ($r) => ((string) $r['source_path']) !== ''));
            usort($pathRows, static fn ($a, $b) => strlen((string) $b['source_path']) <=> strlen((string) $a['source_path']));

            foreach ($pathRows as $row) {
                $sourcePath = (string) $row['source_path'];
                $isWildcard = (bool) $row['is_wildcard'];
                if (!self::matchesPath($currentUri, $currentPath, $sourcePath, $isWildcard)) {
                    continue;
                }
                $targetUrl = (string) $row['target_url'];
                if ($isWildcard && str_contains($targetUrl, '*')) {
                    $targetUrl = self::replaceWildcard($currentPath, $sourcePath, $targetUrl);
                }
                self::performRedirect($targetUrl, (int) $row['redirect_code']);
            }
        } catch (Throwable $e) {
            rex_logger::logException($e);
        }
    }

    /**
     * Prüft, ob der aktuelle Pfad mit dem Quell-Pfad übereinstimmt
     */
    private static function matchesPath(string $currentUri, string $currentPath, string $sourcePath, bool $isWildcard): bool
    {
        if (!$isWildcard) {
            return $currentUri === $sourcePath || $currentPath === $sourcePath;
        }

        if (str_ends_with($sourcePath, '/*')) {
            $base = substr($sourcePath, 0, -2);
            return $currentPath === $base || str_starts_with($currentPath, $base . '/');
        }
        if (str_ends_with($sourcePath, '*')) {
            return str_starts_with($currentPath, substr($sourcePath, 0, -1));
        }

        return $currentPath === $sourcePath;
    }

    /**
     * Ersetzt Wildcards in der Ziel-URL
     */
    private static function replaceWildcard(string $currentPath, string $sourcePath, string $targetUrl): string
    {
        if (str_ends_with($sourcePath, '/*')) {
            $base = substr($sourcePath, 0, -2);
        } elseif (str_ends_with($sourcePath, '*')) {
            $base = substr($sourcePath, 0, -1);
        } else {
            return $targetUrl;
        }

        if (!str_starts_with($currentPath, $base)) {
            return $targetUrl;
        }

        $remainingPath = ltrim(substr($currentPath, strlen($base)), '/');
        // Pfadsegmente sauber kodieren
        $remainingPath = implode('/', array_map('rawurlencode', array_map('rawurldecode', explode('/', $remainingPath))));

        return str_replace('*', $remainingPath, $targetUrl);
    }

    /**
     * Führt die tatsächliche Umleitung durch (Ziel wird validiert)
     */
    private static function performRedirect(string $targetUrl, int $httpCode): void
    {
        $targetUrl = trim($targetUrl);
        if ($targetUrl === '' || preg_match('/[\r\n\x00]/', $targetUrl)) {
            return;
        }
        if (!preg_match('~^https?://~i', $targetUrl)) {
            $targetUrl = 'https://' . ltrim($targetUrl, '/');
        }
        if (filter_var($targetUrl, FILTER_VALIDATE_URL) === false) {
            return;
        }
        $host = parse_url($targetUrl, PHP_URL_HOST);
        if (!is_string($host) || $host === '') {
            return;
        }
        if (!in_array($httpCode, [301, 302, 303, 307, 308], true)) {
            $httpCode = 301;
        }

        // Keine Schleife auf dieselbe URL
        $scheme = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') ? 'https' : 'http';
        $current = $scheme . '://' . rex_server('HTTP_HOST', 'string', '') . rex_server('REQUEST_URI', 'string', '');
        if (rtrim($current, '/') === rtrim($targetUrl, '/')) {
            return;
        }

        rex_response::cleanOutputBuffers();
        if (!headers_sent()) {
            header('Location: ' . $targetUrl, true, $httpCode);
        }
        exit;
    }

    /**
     * Helper-Methode für Konfigurationsabruf
     */
    private static function getConfig(string $key, mixed $default = null): mixed
    {
        return self::getAddon()->getConfig($key, $default);
    }
}
