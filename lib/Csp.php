<?php

namespace KLXM\Upkeep;

use rex;
use rex_addon;
use rex_dir;
use rex_extension;
use rex_extension_point;
use rex_file;
use rex_path;
use rex_request;
use rex_response;

/**
 * Content Security Policy für das Frontend: Richtlinie verwalten, senden, Verstöße sammeln, Scanner.
 *
 * Modi (Config `csp_mode`): off (Standard), report (Content-Security-Policy-Report-Only: nichts wird blockiert,
 * Verstöße werden gemeldet) und enforce (Verstöße werden blockiert).
 *
 * Richtlinie = Grundrichtlinie (nur der eigene Server, keine Inline-Skripte)
 *            + Quellen anderer AddOns (Csp::allow(), z. B. ein Video-AddOn für YouTube)
 *            + Quellen aus den Einstellungen (Config `csp_sources`, eine Zeile „direktive quelle …“),
 *            danach Extension Point UPKEEP_CSP_POLICY (Array direktive => Quellen),
 *            zuletzt die Nonce der Anfrage (rex_response::getNonce(), Config `csp_nonce`, Standard an).
 *
 * Nonce: Kern und AddOns versehen eigene <script>/<style> mit nonce="<?= rex_response::getNonce() ?>". Die Richtlinie
 * nennt diese Nonce in script-src und style-src – aber nur, wenn dort kein 'unsafe-inline' steht: Browser ignorieren
 * 'unsafe-inline', sobald eine Nonce in derselben Direktive steht, das würde sonst erlaubte Inline-Stile sperren.
 *
 * Scanner: ein Admin startet einen Scan; sein Browser bekommt ein Cookie mit Token (2 Stunden gültig). Solange es
 * gilt, schickt jede Frontend-Seite zusätzlich eine Report-Only-Richtlinie, deren Meldungen dem Scan zugeordnet werden.
 * Das Backend lädt die Seiten im iframe (assets/js/csp-scanner.js) und wertet aus, was ohne Klick nicht prüfbar ist.
 *
 * Meldungen gehen an rex_api_upkeep_csp_report (öffentlich, begrenzt und entdoppelt) und liegen unter
 * redaxo/data/addons/upkeep/csp/.
 */
final class Csp
{
    public const MODES = ['off', 'report', 'enforce'];

    /** Grundrichtlinie: nur der eigene Server. Inline-Stile schaltet `csp_inline_styles` zu (Standard an). */
    public const BASE = [
        'default-src' => ["'self'"],
        'script-src' => ["'self'"],
        'style-src' => ["'self'"],
        'img-src' => ["'self'", 'data:', 'blob:'],
        'font-src' => ["'self'", 'data:'],
        'connect-src' => ["'self'"],
        'media-src' => ["'self'", 'blob:'],
        'frame-src' => ["'self'"],
        'worker-src' => ["'self'", 'blob:'],
        'manifest-src' => ["'self'"],
        'object-src' => ["'none'"],
        'base-uri' => ["'self'"],
        'form-action' => ["'self'"],
        'frame-ancestors' => ["'self'"],
    ];

    /**
     * Grundrichtlinie Backend – unverändert aus upkeep 2.x (Schalter `csp_enabled` = Durchsetzen), damit bestehende
     * Backends nach dem Update gleich bleiben. Externe Skripte und Verbindungen sind damit gesperrt; benötigte Quellen
     * werden über die Einstellungen bzw. Csp::allow(…, 'backend') ergänzt.
     */
    public const BACKEND_BASE = [
        'script-src' => ["'self'", "'unsafe-inline'", "'unsafe-eval'"],
        'style-src' => ["'self'", "'unsafe-inline'"],
        'base-uri' => ["'self'"],
        'object-src' => ["'none'"],
        'frame-ancestors' => ["'self'"],
        'form-action' => ["'self'"],
        'img-src' => ["'self'", 'data:', 'https:'],
        'connect-src' => ["'self'"],
    ];

    public const SCOPES = ['frontend', 'backend'];

    /** Direktiven, die in den Einstellungen bzw. per allow() ergänzt werden dürfen */
    public const DIRECTIVES = [
        'default-src', 'script-src', 'style-src', 'img-src', 'font-src', 'connect-src', 'media-src', 'frame-src',
        'worker-src', 'manifest-src', 'object-src', 'base-uri', 'form-action', 'frame-ancestors', 'child-src',
    ];

    public const SCAN_COOKIE = 'upkeep_csp_scan';
    public const SCAN_TTL = 7200;

    private const LIVE_FILE = 'reports.jsonl';
    private const LIVE_MAX_BYTES = 2_000_000;
    private const SCAN_MAX_BYTES = 5_000_000;
    private const SEEN_FILE = 'reports.seen.json';

    /** Quellen, die nie gespeichert werden (Browser-Erweiterungen u. ä.) */
    private const NOISE = '~^(chrome|moz|safari|ms-browser)-extension:|^(about|chrome|edge|opera):|^webkit-masked-url:~i';

    /** @var array<string, array<string, list<string>>> Bereich => Direktive => Quellen */
    private static array $allowed = ['frontend' => [], 'backend' => []];

    /** @var array<string, array<string, string>> Bereich => „direktive quelle“ => AddOn (für die Anzeige) */
    private static array $allowedBy = ['frontend' => [], 'backend' => []];

    private static bool $skip = false;

    private static ?bool $scanning = null;

    // ---------------------------------------------------------------------------------------------
    // API für andere AddOns

    /**
     * Quelle für eine Direktive erlauben, z. B. Csp::allow('frame-src', 'https://www.youtube-nocookie.com', 'videojs').
     * Aufruf im boot.php eines AddOns. $scope: 'frontend', 'backend' oder 'both'.
     */
    public static function allow(string $directive, string $source, string $by = '', string $scope = 'frontend'): void
    {
        $directive = strtolower(trim($directive));
        $source = trim($source);
        if (!in_array($directive, self::DIRECTIVES, true) || !self::validSource($source)) {
            return;
        }
        foreach ('both' === $scope ? self::SCOPES : [$scope] as $s) {
            if (in_array($s, self::SCOPES, true)) {
                self::$allowed[$s][$directive][] = $source;
                self::$allowedBy[$s][$directive . ' ' . $source] = $by;
            }
        }
    }

    /** Für Seiten mit eigener Richtlinie (z. B. eine Anwendung, die ihre CSP selbst sendet): diese Antwort ohne CSP */
    public static function skip(): void
    {
        self::$skip = true;
    }

    /** @return array<string, string> „direktive quelle“ => AddOn */
    public static function allowedByAddons(string $scope = 'frontend'): array
    {
        return self::$allowedBy[$scope] ?? [];
    }

    // ---------------------------------------------------------------------------------------------
    // Einstellungen

    public static function mode(string $scope = 'frontend'): string
    {
        $addon = rex_addon::get('upkeep');
        if ('backend' === $scope) {
            // ohne eigene Einstellung gilt der Schalter aus 2.x / den Empfehlungen
            $mode = (string) $addon->getConfig('csp_backend_mode', $addon->getConfig('csp_enabled', false) ? 'enforce' : 'off');
        } else {
            $mode = (string) $addon->getConfig('csp_mode', 'off');
        }
        return in_array($mode, self::MODES, true) ? $mode : 'off';
    }

    /** Modus speichern; Backend: `csp_enabled` (Empfehlungen) wird mitgeführt */
    public static function setMode(string $scope, string $mode): void
    {
        $addon = rex_addon::get('upkeep');
        $mode = in_array($mode, self::MODES, true) ? $mode : 'off';
        if ('backend' === $scope) {
            $addon->setConfig('csp_backend_mode', $mode);
            $addon->setConfig('csp_enabled', 'off' !== $mode);
            return;
        }
        $addon->setConfig('csp_mode', $mode);
    }

    public static function inlineStyles(): bool
    {
        return (bool) rex_addon::get('upkeep')->getConfig('csp_inline_styles', 1);
    }

    /** Nonce der Anfrage in script-src/style-src (Config `csp_nonce`, Standard an) */
    public static function nonce(): bool
    {
        return (bool) rex_addon::get('upkeep')->getConfig('csp_nonce', 1);
    }

    public static function extraHeaders(): bool
    {
        return (bool) rex_addon::get('upkeep')->getConfig('csp_extra_headers', 0);
    }

    public static function sourcesText(string $scope = 'frontend'): string
    {
        return (string) rex_addon::get('upkeep')->getConfig('backend' === $scope ? 'csp_backend_sources' : 'csp_sources', '');
    }

    public static function setSourcesText(string $scope, string $text): void
    {
        $text = self::formatSources(self::parseSources(mb_substr($text, 0, 8000)));
        rex_addon::get('upkeep')->setConfig('backend' === $scope ? 'csp_backend_sources' : 'csp_sources', $text);
    }

    /**
     * Quellen aus dem Text der Einstellungen. Ungültige Zeilen werden übergangen.
     *
     * @return array<string, list<string>>
     */
    public static function parseSources(string $text): array
    {
        $out = [];
        foreach (preg_split('/\R/', $text) ?: [] as $line) {
            $line = trim((string) preg_replace('/#.*$/', '', $line));
            $parts = preg_split('/\s+/', $line) ?: [];
            $directive = strtolower((string) array_shift($parts));
            if (!in_array($directive, self::DIRECTIVES, true)) {
                continue;
            }
            foreach ($parts as $source) {
                if (self::validSource($source)) {
                    $out[$directive][] = $source;
                }
            }
        }
        return $out;
    }

    /** @param array<string, list<string>> $sources */
    public static function formatSources(array $sources): string
    {
        $lines = [];
        foreach (self::DIRECTIVES as $directive) {
            if (!empty($sources[$directive])) {
                $lines[] = $directive . ' ' . implode(' ', array_values(array_unique($sources[$directive])));
            }
        }
        return implode("\n", $lines);
    }

    /** Quelle zu den Einstellungen hinzufügen (Knopf „Erlauben“ im Scanner / bei Meldungen) */
    public static function addSource(string $directive, string $source, string $scope = 'frontend'): bool
    {
        if (!in_array($directive, self::DIRECTIVES, true) || !self::validSource($source) || !in_array($scope, self::SCOPES, true)) {
            return false;
        }
        $sources = self::parseSources(self::sourcesText($scope));
        $sources[$directive][] = $source;
        self::setSourcesText($scope, self::formatSources($sources));
        return true;
    }

    /** Erlaubte Quellangabe: Schlüsselwort, Schema, Host/URL – ohne Zeichen, die die Richtlinie aufbrechen */
    public static function validSource(string $source): bool
    {
        if ('' === $source || strlen($source) > 200 || preg_match('/[;,\s\'"]/', trim($source, "'"))) {
            return false;
        }
        if (preg_match("/^'(self|none|unsafe-inline|unsafe-eval|wasm-unsafe-eval|unsafe-hashes|strict-dynamic|report-sample|(nonce|sha256|sha384|sha512)-[A-Za-z0-9+\/=_-]+)'$/", $source)) {
            return true;
        }
        if (preg_match('/^[a-z][a-z0-9+.-]*:$/i', $source)) {
            return true; // data: blob: https: …
        }
        return (bool) preg_match('~^([a-z][a-z0-9+.-]*://)?(\*\.)?[a-z0-9.-]+(:(\d+|\*))?(/[^\s;,]*)?$~i', $source);
    }

    // ---------------------------------------------------------------------------------------------
    // Richtlinie

    /** @return array<string, list<string>> */
    public static function directives(string $scope = 'frontend'): array
    {
        if ('backend' === $scope) {
            $policy = self::BACKEND_BASE;
        } else {
            $policy = self::BASE;
            if (self::inlineStyles()) {
                $policy['style-src'][] = "'unsafe-inline'";
            }
        }
        foreach ([self::$allowed[$scope] ?? [], self::parseSources(self::sourcesText($scope))] as $add) {
            foreach ($add as $directive => $sources) {
                foreach ($sources as $source) {
                    // 'none' wird durch eine echte Quelle ersetzt
                    $policy[$directive] = array_values(array_diff($policy[$directive] ?? [], ["'none'"]));
                    $policy[$directive][] = $source;
                }
            }
        }
        $policy = rex_extension::registerPoint(new rex_extension_point('UPKEEP_CSP_POLICY', $policy, ['scope' => $scope]));
        if (self::nonce()) {
            $nonce = "'nonce-" . rex_response::getNonce() . "'";
            foreach (['script-src', 'style-src'] as $directive) {
                $sources = (array) ($policy[$directive] ?? []);
                // nur wo Inline-Code sonst verboten ist ('unsafe-inline' würde neben einer Nonce wirkungslos)
                if (isset($policy[$directive]) && !in_array("'unsafe-inline'", $sources, true) && !in_array("'none'", $sources, true)) {
                    $policy[$directive][] = $nonce;
                }
            }
        }
        $out = [];
        foreach ($policy as $directive => $sources) {
            $sources = array_values(array_unique(array_filter((array) $sources, static fn ($s) => is_string($s) && self::validSource($s))));
            if ($sources) {
                $out[(string) $directive] = $sources;
            }
        }
        return $out;
    }

    /** Richtlinie als Text; $reportUrl leer = ohne report-uri */
    public static function policy(string $reportUrl = '', bool $sample = false, bool $upgrade = false, string $scope = 'frontend'): string
    {
        $parts = [];
        foreach (self::directives($scope) as $directive => $sources) {
            if ($sample && in_array($directive, ['script-src', 'style-src'], true)) {
                $sources[] = "'report-sample'";
            }
            $parts[] = $directive . ' ' . implode(' ', $sources);
        }
        if ($upgrade) {
            $parts[] = 'upgrade-insecure-requests';
        }
        if ('' !== $reportUrl) {
            $parts[] = 'report-uri ' . $reportUrl;
        }
        return implode('; ', $parts);
    }

    public static function reportUrl(string $scanId = '', string $scope = 'frontend'): string
    {
        $base = rtrim((string) parse_url(rex::getServer(), PHP_URL_PATH), '/') . '/';
        return $base . 'index.php?rex-api-call=upkeep_csp_report' . ('backend' === $scope ? '&scope=backend' : '') . ('' !== $scanId ? '&scan=' . rawurlencode($scanId) : '');
    }

    // ---------------------------------------------------------------------------------------------
    // Senden

    public static function register(): void
    {
        if (rex::isBackend()) {
            if ('off' === self::mode('backend')) {
                return;
            }
            rex_extension::register('OUTPUT_FILTER', static function (rex_extension_point $ep) {
                try {
                    self::sendBackend();
                } catch (\Throwable $e) {
                    \rex_logger::logException($e);
                }
                return $ep->getSubject();
            }, rex_extension::LATE);
            return;
        }
        if (!rex::isFrontend()) {
            return;
        }
        if ('off' === self::mode() && !self::extraHeaders() && !isset($_COOKIE[self::SCAN_COOKIE])) {
            return;
        }
        // erst beim Senden: Seiten mit eigener Richtlinie können vorher skip() aufrufen
        rex_extension::register('OUTPUT_FILTER', static function (rex_extension_point $ep) {
            try {
                self::send();
            } catch (\Throwable $e) {
                \rex_logger::logException($e);
            }
            return $ep->getSubject();
        }, rex_extension::LATE);
    }

    private static function sendBackend(): void
    {
        if (self::$skip) {
            return;
        }
        $report = self::reportUrl('', 'backend');
        if ('report' === self::mode('backend')) {
            rex_response::setHeader('Content-Security-Policy-Report-Only', self::policy($report, true, false, 'backend'));
        } else {
            rex_response::setHeader('Content-Security-Policy', self::policy($report, false, false, 'backend'));
        }
    }

    private static function send(): void
    {
        if (self::extraHeaders()) {
            rex_response::setHeader('X-Content-Type-Options', 'nosniff');
            rex_response::setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
            rex_response::setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=(), usb=()');
        }
        $scan = self::activeScanForRequest();
        if (self::$skip) {
            if (null !== $scan) {
                rex_response::setHeader('X-Upkeep-Csp', 'skipped');
            }
            return;
        }
        $https = rex_request::isHttps();
        $mode = self::mode();
        if ('report' === $mode) {
            rex_response::setHeader('Content-Security-Policy-Report-Only', self::policy(self::reportUrl()));
        } elseif ('enforce' === $mode) {
            rex_response::setHeader('Content-Security-Policy', self::policy(self::reportUrl(), false, $https));
        }
        if (null !== $scan) {
            // Scan: aktuelle Richtlinie zusätzlich als Report-Only, Meldungen gehen in den Scan.
            // Im Modus „report“ ersetzt sie die normale Kopfzeile (sonst käme jede Meldung doppelt).
            rex_response::setHeader('Content-Security-Policy-Report-Only', self::policy(self::reportUrl($scan['id']), true));
            rex_response::setHeader('X-Upkeep-Csp', 'scan');
        }
    }

    // ---------------------------------------------------------------------------------------------
    // Scan

    /** @return array{id: string, token: string, started: int, expires: int} */
    public static function startScan(): array
    {
        $scan = [
            'id' => bin2hex(random_bytes(6)),
            'token' => bin2hex(random_bytes(24)),
            'started' => time(),
            'expires' => time() + self::SCAN_TTL,
        ];
        $addon = rex_addon::get('upkeep');
        $addon->setConfig('csp_scan', ['id' => $scan['id'], 'hash' => hash('sha256', $scan['token']), 'started' => $scan['started'], 'expires' => $scan['expires']]);
        rex_file::delete(self::dir() . 'scan.jsonl');
        rex_file::delete(self::dir() . 'scan-pages.json');
        rex_response::sendCookie(self::SCAN_COOKIE, $scan['token'], [
            'expires' => $scan['expires'], 'path' => '/', 'secure' => rex_request::isHttps(), 'httponly' => true, 'samesite' => 'Lax',
        ]);
        return $scan;
    }

    public static function stopScan(): void
    {
        $scan = self::scanInfo();
        if ($scan) {
            $scan['expires'] = min((int) $scan['expires'], time());
            rex_addon::get('upkeep')->setConfig('csp_scan', $scan);
        }
        rex_response::sendCookie(self::SCAN_COOKIE, '', ['expires' => 1, 'path' => '/']);
    }

    /** @return array{id: string, hash: string, started: int, expires: int}|null letzter Scan (auch abgelaufen) */
    public static function scanInfo(): ?array
    {
        $scan = rex_addon::get('upkeep')->getConfig('csp_scan');
        return is_array($scan) && isset($scan['id'], $scan['hash'], $scan['expires']) ? $scan : null;
    }

    public static function scanRunning(): bool
    {
        $scan = self::scanInfo();
        return null !== $scan && (int) $scan['expires'] > time();
    }

    /** Scan dieser Anfrage (gültiges Cookie des Admins), sonst null */
    private static function activeScanForRequest(): ?array
    {
        $token = $_COOKIE[self::SCAN_COOKIE] ?? '';
        if (!is_string($token) || '' === $token) {
            return null;
        }
        $scan = self::scanInfo();
        if (null === $scan || (int) $scan['expires'] < time() || !hash_equals((string) $scan['hash'], hash('sha256', $token))) {
            return null;
        }
        return $scan;
    }

    /** Ergebnis des Scanners je Seite (Status, Hinweise auf nötige Interaktion), vom Backend-Skript übermittelt */
    public static function storeScanPages(array $pages): void
    {
        $clean = [];
        foreach (array_slice($pages, 0, 3000) as $p) {
            if (!is_array($p)) {
                continue;
            }
            $clean[] = [
                'url' => self::clean($p['url'] ?? '', 300),
                'status' => (int) ($p['status'] ?? 0),
                'state' => self::clean($p['state'] ?? '', 20),
                'notes' => array_map(static fn ($n) => self::clean($n, 40), array_slice(array_filter((array) ($p['notes'] ?? []), 'is_string'), 0, 10)),
                'detail' => self::clean($p['detail'] ?? '', 200),
            ];
        }
        rex_file::put(self::dir() . 'scan-pages.json', json_encode($clean, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE));
    }

    /** @return list<array{url: string, status: int, state: string, notes: list<string>, detail: string}> */
    public static function scanPages(): array
    {
        $data = json_decode((string) rex_file::get(self::dir() . 'scan-pages.json'), true);
        return is_array($data) ? $data : [];
    }

    // ---------------------------------------------------------------------------------------------
    // Meldungen

    /** Meldung eines Browsers speichern (rex_api_upkeep_csp_report). $scanId: Meldung gehört zum laufenden Scan. */
    public static function storeReport(array $report, string $scanId = '', string $scope = 'frontend'): void
    {
        $scope = 'backend' === $scope ? 'backend' : 'frontend';
        $r = $report['csp-report'] ?? $report['body'] ?? $report;
        if (!is_array($r)) {
            return;
        }
        $entry = [
            't' => time(),
            'directive' => self::baseDirective(self::clean($r['effective-directive'] ?? $r['effectiveDirective'] ?? $r['violated-directive'] ?? '', 60)),
            'blocked' => self::clean($r['blocked-uri'] ?? $r['blockedURL'] ?? ''),
            'page' => self::clean(self::pageOf((string) ($r['document-uri'] ?? $r['documentURL'] ?? ''))),
            'scope' => $scope,
            'source' => self::clean(preg_replace('/[?#].*$/', '', (string) ($r['source-file'] ?? $r['sourceFile'] ?? ''))),
            'line' => (int) ($r['line-number'] ?? $r['lineNumber'] ?? 0),
            'sample' => self::clean($r['script-sample'] ?? $r['sample'] ?? '', 80),
        ];
        if ('' === $entry['directive'] || preg_match(self::NOISE, $entry['blocked']) || preg_match(self::NOISE, $entry['source'])) {
            return;
        }

        $scan = self::scanInfo();
        if ('' !== $scanId && null !== $scan && hash_equals((string) $scan['id'], $scanId) && (int) $scan['expires'] > time()) {
            $file = self::dir() . 'scan.jsonl';
            $max = self::SCAN_MAX_BYTES;
        } elseif ('off' !== self::mode($scope)) {
            $file = self::dir() . self::LIVE_FILE;
            $max = self::LIVE_MAX_BYTES;
            // gleiche Meldung (Direktive, Quelle, Seite) höchstens einmal je Stunde – der Endpunkt ist öffentlich
            $key = md5($entry['directive'] . '|' . self::sourceKey($entry) . '|' . $entry['page']);
            $seenFile = self::dir() . self::SEEN_FILE;
            $seen = json_decode((string) rex_file::get($seenFile), true);
            $seen = array_filter(is_array($seen) ? $seen : [], static fn ($t) => $t > time() - 3600);
            if (isset($seen[$key]) || count($seen) > 5000) {
                return;
            }
            $seen[$key] = time();
            rex_file::put($seenFile, json_encode($seen));
        } else {
            return;
        }
        if (is_file($file) && filesize($file) > $max) {
            return;
        }
        rex_dir::create(dirname($file));
        file_put_contents($file, json_encode($entry, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) . "\n", FILE_APPEND | LOCK_EX);
    }

    /**
     * Meldungen zusammengefasst je Direktive und Quelle, mit Vorschlag.
     *
     * @return list<array{key: string, directive: string, source: string, kind: string, suggest: string, count: int, pages: list<string>, sample: string, last: int, location: string}>
     */
    public static function findings(string $which = 'live', string $scope = 'frontend'): array
    {
        $file = self::dir() . ('scan' === $which ? 'scan.jsonl' : self::LIVE_FILE);
        if (!is_file($file)) {
            return [];
        }
        $ignored = (array) rex_addon::get('upkeep')->getConfig('csp_ignore', []);
        $current = self::directives($scope);
        $groups = [];
        $fh = fopen($file, 'r');
        while ($fh && false !== ($line = fgets($fh))) {
            $e = json_decode($line, true);
            if (!is_array($e) || empty($e['directive']) || ($e['scope'] ?? 'frontend') !== $scope) {
                continue;
            }
            $source = self::sourceKey($e);
            $key = $scope . ' ' . $e['directive'] . ' ' . $source;
            if (in_array($key, $ignored, true)) {
                continue;
            }
            if (!isset($groups[$key])) {
                [$kind, $suggest] = self::suggest((string) $e['directive'], $source, $scope);
                // inzwischen erlaubt? (z. B. nach „Erlauben“ – alte Meldungen ausblenden)
                if ('allow' === $kind && in_array($suggest, $current[$e['directive']] ?? [], true)) {
                    continue;
                }
                $groups[$key] = ['key' => $key, 'directive' => (string) $e['directive'], 'source' => $source, 'kind' => $kind, 'suggest' => $suggest,
                    'count' => 0, 'pages' => [], 'sample' => '', 'last' => 0, 'location' => ''];
            }
            $g = &$groups[$key];
            ++$g['count'];
            $g['pages'][$e['page']] = true;
            $g['last'] = max($g['last'], (int) $e['t']);
            if ('' === $g['sample'] && '' !== ($e['sample'] ?? '')) {
                $g['sample'] = (string) $e['sample'];
            }
            if ('' === $g['location'] && '' !== ($e['source'] ?? '') && $e['source'] !== $e['page']) {
                $g['location'] = $e['source'] . ($e['line'] ? ':' . $e['line'] : '');
            }
            unset($g);
        }
        if ($fh) {
            fclose($fh);
        }
        foreach ($groups as &$g) {
            $g['pages'] = array_keys($g['pages']);
        }
        unset($g);
        usort($groups, static fn ($a, $b) => [count($b['pages']), $b['count']] <=> [count($a['pages']), $a['count']]);
        return array_values($groups);
    }

    public static function ignore(string $key): void
    {
        $addon = rex_addon::get('upkeep');
        $ignored = (array) $addon->getConfig('csp_ignore', []);
        $ignored[] = mb_substr($key, 0, 300);
        $addon->setConfig('csp_ignore', array_values(array_unique(array_slice($ignored, -500))));
    }

    public static function clearReports(string $which = 'live'): void
    {
        if ('scan' === $which) {
            rex_file::delete(self::dir() . 'scan.jsonl');
            rex_file::delete(self::dir() . 'scan-pages.json');
            return;
        }
        rex_file::delete(self::dir() . self::LIVE_FILE);
        rex_file::delete(self::dir() . self::SEEN_FILE);
    }

    /**
     * Was tun mit einem Verstoß?
     * allow: Quelle erlauben ($suggest = Quellangabe) · inline: Inline-Code im Quelltext auslagern ·
     * inline-style: Inline-Stile erlauben (Einstellung) · eval: eval()/new Function im Skript · other: prüfen.
     *
     * @return array{0: string, 1: string}
     */
    public static function suggest(string $directive, string $source, string $scope = 'frontend'): array
    {
        return match (true) {
            'inline' === $source && 'style-src' === $directive && 'frontend' === $scope => ['inline-style', "'unsafe-inline'"],
            'inline' === $source => ['inline', ''],
            'eval' === $source, 'wasm-eval' === $source => ['eval', ''],
            'self' === $source => ['allow', "'self'"],
            (bool) preg_match('/^[a-z][a-z0-9+.-]*:$/', $source) => ['allow', $source],
            (bool) preg_match('~^https?://~', $source) => ['allow', $source],
            default => ['other', ''],
        };
    }

    /** script-src-elem → script-src usw.: ergänzt wird immer die Hauptdirektive */
    public static function baseDirective(string $directive): string
    {
        $directive = strtolower(trim(explode(' ', $directive)[0]));
        return (string) preg_replace('/-(elem|attr)$/', '', $directive);
    }

    /** Quelle einer Meldung: inline/eval, Schema (data:) oder Herkunft (https://host), eigene Seite = self */
    private static function sourceKey(array $e): string
    {
        $blocked = (string) ($e['blocked'] ?? '');
        if (in_array($blocked, ['inline', 'eval', 'wasm-eval'], true)) {
            return $blocked;
        }
        if (preg_match('~^([a-z][a-z0-9+.-]*):(?!//)~i', $blocked, $m)) {
            return strtolower($m[1]) . ':';
        }
        if (preg_match('~^(https?|wss?)://[^/?#]+~i', $blocked, $m)) {
            $origin = strtolower($m[0]);
            $page = (string) ($e['page'] ?? '');
            if ('' !== $page && str_starts_with(strtolower($page) . '/', $origin . '/')) {
                return 'self';
            }
            return $origin;
        }
        return '' !== $blocked ? $blocked : 'inline';
    }

    /** Seite ohne Abfrage – im Backend bleibt die Backend-Seite (page=…) erhalten */
    private static function pageOf(string $url): string
    {
        $path = (string) preg_replace('/[?#].*$/', '', $url);
        if (preg_match('/[?&]page=([a-z0-9_\/.-]+)/i', $url, $m)) {
            $path .= '?page=' . $m[1];
        }
        return $path;
    }

    private static function clean(mixed $v, int $len = 300): string
    {
        $s = is_scalar($v) ? (string) $v : '';
        return mb_substr((string) preg_replace('/[\x00-\x1F\x7F]/u', '', $s), 0, $len);
    }

    private static function dir(): string
    {
        return rex_path::addonData('upkeep', 'csp/');
    }
}
