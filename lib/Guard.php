<?php

namespace KLXM\Upkeep;

use Throwable;

/**
 * Upkeep-Schutz für Software außerhalb von REDAXO im selben Webroot (Forum, Statistik, Kurse …).
 *
 * Der Guard läuft ohne REDAXO-Boot und ohne Datenbankzugang. Er nutzt keine rex_*-Klassen.
 *
 * - Lesen: upkeep schreibt bei jeder Änderung ein Abbild (`<data>/guard/state.php`): Sperren, Positivliste,
 *   Proxy-/CDN-Vertrauen, Grenzwerte und Texte der Sperrseite (GuardSync::export()).
 * - Besucher-IP: dieselbe Logik wie in REDAXO (ClientIp, mit den Einstellungen aus dem Abbild).
 * - Sperren: gesperrte Adressen bekommen die Sperrseite mit Status 403 (protect(), blockPage()).
 * - Melden: fail() zählt Fehlversuche (z. B. Fehl-Logins), report() meldet Ereignisse mit Schweregrad wie
 *   IntrusionPrevention::reportExternalThreat(). Wird eine Grenze erreicht, sperrt der Guard sofort lokal
 *   (`pending.json`). Alle Ereignisse gehen in eine Warteschlange (`queue.jsonl`), die upkeep beim nächsten
 *   REDAXO-Aufruf bzw. per Cronjob ins Protokoll und in die Sperrliste übernimmt (GuardSync::import()).
 *
 * Fehler führen nie zum Abbruch der Seite (fail open). Ohne Abbild oder bei ausgeschaltetem Guard tut er nichts.
 */
final class Guard
{
    /** Format des Abbilds */
    public const STATE_VERSION = 1;

    public const STATE_FILE = 'state.php';
    public const PENDING_FILE = 'pending.json';
    public const COUNTER_FILE = 'counters.json';
    public const QUEUE_FILE = 'queue.jsonl';
    public const LOCK_FILE = 'guard.lock';

    /** Warteschlange nicht unbegrenzt wachsen lassen, falls upkeep sie länger nicht abholt */
    private const QUEUE_MAX_BYTES = 5_000_000;

    private const COUNTER_MAX = 5000;
    private const PENDING_MAX = 5000;

    /** Sperrdauern wie IntrusionPrevention::reportExternalThreat() (Sekunden) */
    private const REPORT_BLOCK = ['critical' => 86400, 'high' => 3600, 'medium' => 1800];

    /** Mittlere Meldungen: ab so vielen in 24 h wird gesperrt (wie reportExternalThreat) */
    private const REPORT_MEDIUM_LIMIT = 3;

    private static ?string $dir = null;

    /** @var array<string, mixed>|null */
    private static ?array $state = null;

    private static bool $loaded = false;

    /** @var array<string, array<string, mixed>>|null */
    private static ?array $pending = null;

    /**
     * Legt den Ordner des Abbilds fest (Standard: Konstante UPKEEP_GUARD_DIR, sonst
     * `redaxo/data/addons/upkeep/guard` neben dem AddOn – klassische REDAXO-Struktur).
     */
    public static function init(?string $dir = null): void
    {
        if (null === $dir && defined('UPKEEP_GUARD_DIR')) {
            $dir = (string) constant('UPKEEP_GUARD_DIR');
        }
        $dir ??= dirname(__DIR__, 4) . '/data/addons/upkeep/guard';
        self::$dir = rtrim($dir, '/\\') . '/';
        self::$state = null;
        self::$loaded = false;
        self::$pending = null;
    }

    /**
     * Ist der Guard eingeschaltet (Abbild vorhanden, in upkeep aktiviert)?
     */
    public static function isEnabled(): bool
    {
        $state = self::state();
        return null !== $state && !empty($state['enabled']);
    }

    /**
     * Sperrt das IPS gerade (IPS an, nicht nur beobachten)?
     */
    private static function isEnforcing(): bool
    {
        $state = self::state();
        return null !== $state && !empty($state['enabled']) && !empty($state['ips']) && empty($state['monitor']);
    }

    /**
     * Echte Besucher-IP (hinter CDN/Proxy wie in REDAXO ermittelt).
     */
    public static function clientIp(): string
    {
        self::state();
        return ClientIp::get();
    }

    /**
     * Setzt $_SERVER['REMOTE_ADDR'] auf die echte Besucher-IP – für Software, die nur REMOTE_ADDR auswertet.
     * Die ursprüngliche Adresse (Proxy) steht danach in $_SERVER['UPKEEP_PROXY_ADDR']. Nur bei eingeschaltetem Guard.
     */
    public static function useRealRemoteAddr(): void
    {
        try {
            if (!self::isEnabled() || PHP_SAPI === 'cli') {
                return;
            }
            $ip = self::clientIp();
            $remote = (string) ($_SERVER['REMOTE_ADDR'] ?? '');
            if ('0.0.0.0' !== $ip && $ip !== $remote) {
                $_SERVER['UPKEEP_PROXY_ADDR'] = $remote;
                $_SERVER['REMOTE_ADDR'] = $ip;
            }
        } catch (Throwable) {
        }
    }

    /**
     * Weist gesperrte Besucher mit der Sperrseite (403) ab und beendet die Anfrage. Sonst passiert nichts.
     */
    public static function protect(): void
    {
        try {
            if (PHP_SAPI === 'cli' || !self::isBlocked()) {
                return;
            }
            $page = self::blockPage();
        } catch (Throwable) {
            return;
        }
        while (ob_get_level() > 0) {
            @ob_end_clean();
        }
        if (!headers_sent()) {
            http_response_code($page['status']);
            foreach ($page['headers'] as $name => $value) {
                header($name . ': ' . $value);
            }
        }
        echo $page['body'];
        exit;
    }

    /**
     * Ist die Adresse (Standard: aktueller Besucher) gesperrt? Positivliste geht vor.
     * Ohne Guard, bei ausgeschaltetem IPS oder im Beobachtungsmodus immer false.
     */
    public static function isBlocked(?string $ip = null): bool
    {
        return null !== self::blockInfo($ip);
    }

    /**
     * Steht die Adresse auf der Positivliste (inkl. erlaubter IPs der Wartung)?
     */
    public static function isAllowlisted(?string $ip = null): bool
    {
        try {
            $state = self::state();
            if (null === $state) {
                return false;
            }
            $ip ??= self::clientIp();
            $now = time();
            foreach ((array) ($state['allow'] ?? []) as $entry) {
                if (0 !== $entry[1] && $entry[1] < $now) {
                    continue;
                }
                if (ClientIp::inList($ip, [$entry[0]])) {
                    return true;
                }
            }
        } catch (Throwable) {
        }
        return false;
    }

    /**
     * Zählt einen Fehlversuch (z. B. fehlgeschlagene Anmeldung, abgewiesene Registrierung) für den Besucher.
     * Erreicht er die Grenze (Standard aus upkeep: Einstellungen > Schutz > Externe Anwendungen), wird die Adresse
     * sofort gesperrt (selbst aufhebbar wie andere automatische Sperren). Jeder Versuch erscheint im Protokoll.
     *
     * @param string $type Ereignistyp fürs Protokoll, z. B. `flarum_login_failed`
     * @return bool true, wenn der Besucher jetzt gesperrt ist
     */
    public static function fail(string $type, string $details = '', ?int $limit = null, ?int $window = null, ?int $blockSeconds = null): bool
    {
        try {
            $state = self::state();
            if (null === $state || empty($state['enabled'])) {
                return false;
            }
            $ip = self::clientIp();
            if (!self::isValidIp($ip)) {
                return false;
            }
            $type = self::cleanType($type);
            $limit = max(1, $limit ?? (int) ($state['fail']['limit'] ?? 10));
            $window = max(10, $window ?? (int) ($state['fail']['window'] ?? 900));
            $blockSeconds = max(60, min(30 * 86400, $blockSeconds ?? (int) ($state['fail']['block'] ?? 3600)));

            $canBlock = self::canBlock($ip);
            $blocked = false;
            self::locked(static function () use ($ip, $type, $details, $limit, $window, $blockSeconds, $canBlock, &$blocked): void {
                $key = ClientIp::bucket($ip) . '|' . $type;
                $count = self::count($key, $window);
                if ($canBlock && $count >= $limit) {
                    $blocked = true;
                    self::resetCount($key);
                }
                if ($blocked) {
                    self::addEvent($ip, $type, 'high', 'Too many failed attempts (' . $count . ' in ' . $window . ' s)' . ('' !== $details ? ': ' . $details : ''), 'temporary_block', $blockSeconds, 'rate_limit');
                } else {
                    self::addEvent($ip, $type, 'low', $details, 'logged');
                }
            });
            return $blocked;
        } catch (Throwable) {
            return false;
        }
    }

    /**
     * Meldet ein Ereignis mit Schweregrad, gleiche Wirkung wie IntrusionPrevention::reportExternalThreat():
     * critical 24 h Sperre, high 1 h, medium ab 3 Meldungen in 24 h 30 min, low nur Protokoll.
     *
     * @return bool true, wenn der Besucher jetzt gesperrt ist
     */
    public static function report(string $type, string $severity = 'medium', string $details = ''): bool
    {
        try {
            $state = self::state();
            if (null === $state || empty($state['enabled'])) {
                return false;
            }
            $ip = self::clientIp();
            if (!self::isValidIp($ip)) {
                return false;
            }
            $type = self::cleanType($type);
            $severity = in_array($severity, ['low', 'medium', 'high', 'critical'], true) ? $severity : 'medium';
            $canBlock = self::canBlock($ip);
            $blocked = false;
            self::locked(static function () use ($ip, $type, $severity, $details, $canBlock, &$blocked): void {
                $seconds = 0;
                if ('critical' === $severity || 'high' === $severity) {
                    $seconds = self::REPORT_BLOCK[$severity];
                } elseif ('medium' === $severity) {
                    $key = ClientIp::bucket($ip) . '|__medium';
                    if (self::count($key, 86400) >= self::REPORT_MEDIUM_LIMIT && $canBlock) {
                        $seconds = self::REPORT_BLOCK['medium'];
                        self::resetCount($key);
                    }
                }
                $blocked = $canBlock && $seconds > 0;
                $category = preg_match('/spam|mail|form|regist/i', $type) ? 'spam' : 'suspicious';
                self::addEvent($ip, $type, $severity, $details, $blocked ? 'temporary_block' : 'logged', $blocked ? $seconds : 0, $category);
            });
            return $blocked;
        } catch (Throwable) {
            return false;
        }
    }

    /**
     * Sperrseite für den aktuellen Besucher (für Einbindungen mit eigenem Antwortobjekt, z. B. PSR-7).
     *
     * @return array{status: int, headers: array<string, string>, body: string}
     */
    public static function blockPage(): array
    {
        $state = self::state() ?? [];
        $info = self::blockInfo() ?? ['unlock' => false, 'category' => 'blocked'];
        $nonce = bin2hex(random_bytes(16));
        $lang = self::detectLanguage();
        $texts = (array) ($state['page'][$lang] ?? $state['page']['de'] ?? []);
        $t = static fn (string $key): string => (string) ($texts[$key] ?? '');
        $e = static fn (string $s): string => htmlspecialchars($s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
        $ip = self::clientIp();
        $unlockUrl = (string) ($state['unlock_url'] ?? '/');
        $canUnlock = !empty($info['unlock']) && !empty($state['unlock']) && '' !== $unlockUrl;
        $title = $t('title') ?: 'Access denied';
        $intro = $t('reason_' . $info['category']) ?: $t('reason_blocked');

        $h = [];
        $h[] = '<!doctype html>';
        $h[] = '<html lang="' . $e($lang) . '">';
        $h[] = '<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">';
        $h[] = '<meta name="robots" content="noindex, nofollow"><meta name="color-scheme" content="light dark">';
        $h[] = '<title>' . $e($title) . '</title>';
        $h[] = '<style nonce="' . $nonce . '">' . str_replace('</', '<\/', (string) ($state['page']['css'] ?? '')) . '</style>';
        $h[] = '</head><body class="upk-bp">';
        $h[] = '<main class="upk-bp__card" aria-labelledby="upk-bp-title">';
        $h[] = '<div class="upk-bp__icon" aria-hidden="true"><svg viewBox="0 0 24 24" width="28" height="28" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l7 3v5c0 4.5-3 8.3-7 10-4-1.7-7-5.5-7-10V6l7-3z"/><path d="M9.5 12.5l1.8 1.8 3.4-3.6"/></svg></div>';
        $h[] = '<h1 id="upk-bp-title" class="upk-bp__title">' . $e($title) . '</h1>';
        $h[] = '<p class="upk-bp__lead">' . $e($intro) . '</p>';
        if ($canUnlock) {
            $h[] = '<section class="upk-bp__unlock">';
            $h[] = '<p class="upk-bp__text">' . $e($t('guard_unlock_text')) . '</p>';
            $h[] = '<p><a class="upk-bp__button" href="' . $e($unlockUrl) . '" target="_top">' . $e($t('guard_unlock_link')) . '</a></p>';
            $h[] = '</section>';
        } else {
            $h[] = '<p class="upk-bp__text">' . $e($t('no_self_unlock')) . '</p>';
        }
        $h[] = '<dl class="upk-bp__meta">';
        $h[] = '<div><dt>' . $e($t('your_ip')) . '</dt><dd><code>' . $e($ip) . '</code></dd></div>';
        $h[] = '<div><dt>' . $e($t('time')) . '</dt><dd>' . $e(date('Y-m-d H:i T')) . '</dd></div>';
        $h[] = '</dl>';
        $contact = trim((string) ($state['page']['contact'] ?? ''));
        if ('' !== $contact) {
            $contactHtml = (string) preg_replace('/([a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,})/i', '<a href="mailto:$1">$1</a>', nl2br($e($contact), false));
            $h[] = '<div class="upk-bp__contact"><h2 class="upk-bp__subtitle">' . $e($t('contact')) . '</h2><p>' . $contactHtml . '</p></div>';
        }
        $h[] = '</main></body></html>';

        return [
            'status' => 403,
            'headers' => [
                'Content-Type' => 'text/html; charset=utf-8',
                'Cache-Control' => 'no-store, no-cache, must-revalidate, max-age=0',
                'Pragma' => 'no-cache',
                'Expires' => '0',
                'X-Content-Type-Options' => 'nosniff',
                // Fremdsoftware läuft teils im iframe der eigenen Website (z. B. Forum): gleiche Herkunft erlauben
                'X-Frame-Options' => 'SAMEORIGIN',
                'Referrer-Policy' => 'no-referrer',
                'X-Robots-Tag' => 'noindex, nofollow',
                'Content-Security-Policy' => "default-src 'none'; style-src 'nonce-{$nonce}'; img-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'self'",
            ],
            'body' => implode("\n", $h),
        ];
    }

    /**
     * Zustand fürs Backend und für Tests.
     *
     * @return array{dir: string, enabled: bool, generated: int, pending: int, queue_bytes: int}
     */
    public static function status(): array
    {
        $state = self::state();
        $dir = self::dir();
        return [
            'dir' => $dir,
            'enabled' => self::isEnabled(),
            'generated' => (int) ($state['generated'] ?? 0),
            'pending' => count(self::pending()),
            'queue_bytes' => is_file($dir . self::QUEUE_FILE) ? (int) @filesize($dir . self::QUEUE_FILE) : 0,
        ];
    }

    // ------------------------------------------------------------------
    // Gemeinsam mit GuardSync (REDAXO-Seite)
    // ------------------------------------------------------------------

    /**
     * Ordner des Abbilds (mit abschließendem Schrägstrich).
     */
    public static function dir(): string
    {
        if (null === self::$dir) {
            self::init();
        }
        return (string) self::$dir;
    }

    /**
     * Führt $fn unter der Dateisperre des Guards aus (Zähler, lokale Sperren, Warteschlange).
     */
    public static function locked(callable $fn): void
    {
        $dir = self::dir();
        if (!is_dir($dir)) {
            return;
        }
        $fh = @fopen($dir . self::LOCK_FILE, 'c');
        if (false === $fh) {
            return;
        }
        try {
            if (flock($fh, LOCK_EX)) {
                try {
                    $fn();
                } finally {
                    flock($fh, LOCK_UN);
                }
            }
        } finally {
            fclose($fh);
        }
    }

    /**
     * @return array<string, mixed>
     */
    public static function readJson(string $file): array
    {
        $path = self::dir() . $file;
        if (!is_file($path)) {
            return [];
        }
        $data = json_decode((string) @file_get_contents($path), true);
        return is_array($data) ? $data : [];
    }

    /**
     * Schreibt atomar (temporäre Datei + rename): Leser sehen nie eine halb geschriebene Datei.
     *
     * @param array<string, mixed> $data
     */
    public static function writeJson(string $file, array $data): bool
    {
        return self::writeAtomic(self::dir() . $file, (string) json_encode($data, JSON_UNESCAPED_SLASHES));
    }

    public static function writeAtomic(string $path, string $content): bool
    {
        $tmp = $path . '.' . bin2hex(random_bytes(6)) . '.tmp';
        if (false === @file_put_contents($tmp, $content)) {
            return false;
        }
        @chmod($tmp, 0664);
        if (!@rename($tmp, $path)) {
            @unlink($tmp);
            return false;
        }
        if (function_exists('opcache_invalidate') && str_ends_with($path, '.php')) {
            @opcache_invalidate($path, true);
        }
        return true;
    }

    /**
     * Vergleichbare Schreibweise einer Adresse (IPv6 verkürzt, IPv4-mapped als IPv4).
     */
    public static function canonical(string $ip): string
    {
        $ip = trim($ip);
        if (0 === stripos($ip, '::ffff:') && false !== filter_var(substr($ip, 7), FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            $ip = substr($ip, 7);
        }
        $bin = @inet_pton($ip);
        if (false === $bin) {
            return $ip;
        }
        $out = inet_ntop($bin);
        return false !== $out ? $out : $ip;
    }

    /**
     * Entfernt lokale Sperren und Zähler einer Adresse (nach Entsperren in upkeep).
     */
    public static function forget(string $ip): void
    {
        try {
            $canon = self::canonical($ip);
            $bucket = ClientIp::bucket($ip) . '|';
            self::locked(static function () use ($canon, $bucket): void {
                $pending = self::readJson(self::PENDING_FILE);
                if (isset($pending[$canon])) {
                    unset($pending[$canon]);
                    self::writeJson(self::PENDING_FILE, $pending);
                }
                $counters = self::readJson(self::COUNTER_FILE);
                $before = count($counters);
                $counters = array_filter($counters, static fn ($k) => !str_starts_with((string) $k, $bucket), ARRAY_FILTER_USE_KEY);
                if (count($counters) !== $before) {
                    self::writeJson(self::COUNTER_FILE, $counters);
                }
            });
            self::$pending = null;
        } catch (Throwable) {
        }
    }

    /**
     * Setzt den Speicher dieses Requests zurück (Tests, nach dem Export).
     */
    public static function reset(): void
    {
        self::$state = null;
        self::$loaded = false;
        self::$pending = null;
    }

    // ------------------------------------------------------------------
    // Intern
    // ------------------------------------------------------------------

    /**
     * @return array<string, mixed>|null
     */
    private static function state(): ?array
    {
        if (self::$loaded) {
            return self::$state;
        }
        self::$loaded = true;
        $state = null;
        try {
            $file = self::dir() . self::STATE_FILE;
            if (is_file($file)) {
                $data = include $file;
                if (is_array($data) && self::STATE_VERSION === ($data['v'] ?? null)) {
                    $state = $data;
                }
            }
        } catch (Throwable) {
            $state = null;
        }
        self::$state = $state;
        // Innerhalb von REDAXO gilt die Konfiguration des AddOns, sonst die aus dem Abbild
        if (!class_exists('rex', false)) {
            if (null !== $state) {
                ClientIp::configure((array) ($state['trust'] ?? []), isset($state['cdn_ranges']) && is_array($state['cdn_ranges']) ? $state['cdn_ranges'] : null);
            } else {
                // Ohne Abbild: Standardwerte von upkeep (bekannte CDNs und lokale Proxys vertrauenswürdig)
                ClientIp::configure(['list' => [], 'cdn' => true, 'private' => true]);
            }
        }
        return $state;
    }

    /**
     * Sperre des Besuchers: null = nicht gesperrt, sonst ['unlock' => selbst aufhebbar, 'category' => Grundkategorie].
     *
     * @return array{unlock: bool, category: string}|null
     */
    private static function blockInfo(?string $ip = null): ?array
    {
        try {
            if (!self::isEnforcing()) {
                return null;
            }
            $state = (array) self::state();
            $ip ??= self::clientIp();
            if (!self::isValidIp($ip) || self::isAllowlisted($ip)) {
                return null;
            }
            $now = time();
            $canon = self::canonical($ip);

            $entry = $state['blocked'][$canon] ?? null;
            if (is_array($entry) && (0 === $entry[0] || $entry[0] > $now)) {
                return ['unlock' => (bool) $entry[1], 'category' => (string) ($entry[2] ?? 'blocked')];
            }
            foreach ((array) ($state['blocked_cidr'] ?? []) as $range) {
                if ((0 === $range[1] || $range[1] > $now) && ClientIp::inCidr($ip, $range[0])) {
                    return ['unlock' => false, 'category' => 'blocked'];
                }
            }
            $pending = self::pending()[$canon] ?? null;
            if (is_array($pending) && (int) ($pending['e'] ?? 0) > $now) {
                return ['unlock' => (bool) ($pending['u'] ?? false), 'category' => (string) ($pending['c'] ?? 'blocked')];
            }
        } catch (Throwable) {
        }
        return null;
    }

    /**
     * Darf der Guard diese Adresse sperren? (IPS sperrt, keine Positivliste, kein Proxy/CDN, noch nicht gesperrt)
     */
    private static function canBlock(string $ip): bool
    {
        return self::isEnforcing() && !self::isAllowlisted($ip) && !ClientIp::isTrustedProxy($ip) && null === self::blockInfo($ip);
    }

    /**
     * Wurde die Adresse kürzlich selbst entsperrt? Dann ist eine neue Sperre nicht selbst aufhebbar.
     */
    private static function recentlyUnlocked(string $ip): bool
    {
        $exp = self::state()['unlocked'][self::canonical($ip)] ?? null;
        return null !== $exp && (0 === $exp || $exp > time());
    }

    /**
     * @return array<string, array<string, mixed>>
     */
    private static function pending(): array
    {
        if (null === self::$pending) {
            self::$pending = is_file(self::dir() . self::PENDING_FILE) ? self::readJson(self::PENDING_FILE) : [];
        }
        return self::$pending;
    }

    /**
     * Zähler im Zeitfenster erhöhen (nur unter locked()). Liefert den neuen Stand.
     */
    private static function count(string $key, int $window): int
    {
        $now = time();
        $counters = array_filter(self::readJson(self::COUNTER_FILE), static fn ($c) => is_array($c) && (int) ($c['e'] ?? 0) >= $now);
        $entry = $counters[$key] ?? ['n' => 0, 'e' => $now + $window];
        $entry['n'] = (int) $entry['n'] + 1;
        $counters[$key] = $entry;
        if (count($counters) > self::COUNTER_MAX) {
            uasort($counters, static fn ($a, $b) => $b['e'] <=> $a['e']);
            $counters = array_slice($counters, 0, self::COUNTER_MAX, true);
        }
        self::writeJson(self::COUNTER_FILE, $counters);
        return $entry['n'];
    }

    private static function resetCount(string $key): void
    {
        $counters = self::readJson(self::COUNTER_FILE);
        unset($counters[$key]);
        self::writeJson(self::COUNTER_FILE, $counters);
    }

    /**
     * Ereignis in die Warteschlange schreiben, bei Sperre zusätzlich lokal sperren (nur unter locked()).
     */
    private static function addEvent(string $ip, string $type, string $severity, string $details, string $action, int $blockSeconds = 0, string $category = 'blocked'): void
    {
        $dir = self::dir();
        $now = time();
        $afterUnlock = $blockSeconds > 0 && self::recentlyUnlocked($ip);
        $event = [
            't' => $now,
            'ip' => $ip,
            'type' => $type,
            'severity' => $severity,
            'details' => mb_substr($details, 0, 500),
            'uri' => mb_substr((string) ($_SERVER['REQUEST_URI'] ?? ''), 0, 2000),
            'ua' => mb_substr((string) ($_SERVER['HTTP_USER_AGENT'] ?? ''), 0, 500),
            'method' => substr((string) ($_SERVER['REQUEST_METHOD'] ?? 'GET'), 0, 10),
            'action' => $action,
        ];
        if ($blockSeconds > 0) {
            $event['block_until'] = $now + $blockSeconds;
            $event['source'] = $afterUnlock ? 'after_unlock' : 'external';
            $event['reason'] = 'External report (guard): ' . $type;
        }

        $queue = $dir . self::QUEUE_FILE;
        if (!is_file($queue) || (int) @filesize($queue) < self::QUEUE_MAX_BYTES || $blockSeconds > 0) {
            @file_put_contents($queue, json_encode($event, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE) . "\n", FILE_APPEND);
        }

        if ($blockSeconds > 0) {
            $pending = array_filter(self::readJson(self::PENDING_FILE), static fn ($p) => is_array($p) && (int) ($p['e'] ?? 0) > $now);
            $pending[self::canonical($ip)] = ['e' => $now + $blockSeconds, 'u' => !$afterUnlock, 'c' => $category, 't' => $type];
            if (count($pending) > self::PENDING_MAX) {
                uasort($pending, static fn ($a, $b) => $b['e'] <=> $a['e']);
                $pending = array_slice($pending, 0, self::PENDING_MAX, true);
            }
            self::writeJson(self::PENDING_FILE, $pending);
            self::$pending = $pending;
        }
    }

    private static function isValidIp(string $ip): bool
    {
        return '' !== $ip && '0.0.0.0' !== $ip && '::' !== $ip && false !== filter_var($ip, FILTER_VALIDATE_IP);
    }

    private static function cleanType(string $type): string
    {
        $type = substr((string) preg_replace('/[^a-z0-9_\-]/i', '_', $type), 0, 100);
        return '' !== $type ? $type : 'external';
    }

    /**
     * de oder en nach Accept-Language (wie BlockPage)
     */
    private static function detectLanguage(): string
    {
        $header = strtolower((string) ($_SERVER['HTTP_ACCEPT_LANGUAGE'] ?? ''));
        $best = null;
        $bestQ = -1.0;
        foreach (explode(',', $header) as $i => $part) {
            $bits = explode(';', trim($part));
            $q = 1.0;
            if (isset($bits[1]) && preg_match('/q=([0-9.]+)/', $bits[1], $m)) {
                $q = (float) $m[1];
            }
            $q -= $i * 0.0001;
            $lang = substr(trim($bits[0]), 0, 2);
            if (in_array($lang, ['de', 'en'], true) && $q > $bestQ) {
                $best = $lang;
                $bestQ = $q;
            }
        }
        return $best ?? 'de';
    }
}
