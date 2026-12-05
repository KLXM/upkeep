<?php

namespace KLXM\Upkeep;

use rex;
use rex_addon;
use rex_dir;
use rex_file;
use rex_i18n;
use rex_logger;
use rex_path;
use rex_sql;
use Throwable;

/**
 * REDAXO-Seite des Guards (Schutz für Software außerhalb von REDAXO, siehe Guard).
 *
 * - export(): schreibt das Abbild `guard/state.php` (Sperren, Positivliste, Proxy-/CDN-Vertrauen, Grenzwerte, Texte).
 * - import(): übernimmt Ereignisse und lokale Sperren des Guards ins Protokoll und in die Sperrliste.
 * - changed(): nach Änderungen an Sperr- oder Positivliste – Abbild am Ende des Requests neu schreiben.
 *
 * Solange der Guard nicht eingeschaltet ist (guard_active), legt diese Klasse keine Dateien an.
 */
final class GuardSync
{
    /** Ab diesem Alter schreibt ein REDAXO-Aufruf das Abbild neu (Sekunden) – Sicherheitsnetz für Änderungen ohne Hook */
    public const MAX_AGE = 300;

    /** Höchstens so viele Sperren im Abbild */
    private const MAX_BLOCKS = 50000;

    private static bool $scheduled = false;

    public static function isActive(): bool
    {
        return (bool) rex_addon::get('upkeep')->getConfig('guard_active', 0);
    }

    public static function dir(): string
    {
        return rex_path::addonData('upkeep', 'guard/');
    }

    /**
     * Abbild am Ende des Requests neu schreiben (höchstens einmal je Request).
     */
    public static function changed(): void
    {
        if (self::$scheduled) {
            return;
        }
        try {
            if (!self::isActive() && !is_file(self::dir() . Guard::STATE_FILE)) {
                return;
            }
        } catch (Throwable) {
            return;
        }
        self::$scheduled = true;
        register_shutdown_function(static function (): void {
            self::$scheduled = false;
            self::export();
        });
    }

    /**
     * Bei jedem REDAXO-Aufruf (nur bei eingeschaltetem Guard): Warteschlange übernehmen, veraltetes Abbild erneuern.
     */
    public static function onRequest(): void
    {
        $dir = self::dir();
        $queue = $dir . Guard::QUEUE_FILE;
        if (is_file($queue) && (int) @filesize($queue) > 0) {
            self::import();
            return;
        }
        $state = $dir . Guard::STATE_FILE;
        if (!is_file($state) || time() - (int) @filemtime($state) > self::MAX_AGE) {
            self::export();
        }
    }

    /**
     * Übernehmen und Abbild schreiben (Cronjob, Konsole, Einstellungen).
     *
     * @return array{events: int, blocks: int, exported: bool}
     */
    public static function sync(): array
    {
        $result = self::import(false);
        $result['exported'] = self::export();
        return $result;
    }

    /**
     * Schreibt das Abbild für den Guard. Ist der Guard ausgeschaltet, wird ein bestehendes Abbild
     * auf „aus“ gesetzt (Fremdsoftware prüft dann nichts mehr); ohne bestehendes Abbild passiert nichts.
     */
    public static function export(): bool
    {
        try {
            $dir = self::dir();
            $active = self::isActive();
            if (!$active && !is_file($dir . Guard::STATE_FILE)) {
                return false;
            }
            if (!is_dir($dir)) {
                rex_dir::create($dir);
            }
            self::protectDir($dir);
            $state = $active ? self::buildState() : ['v' => Guard::STATE_VERSION, 'generated' => time(), 'enabled' => false];
            $php = "<?php\n\n// upkeep guard state – generated " . date('c') . ", do not edit\n\nreturn " . var_export($state, true) . ";\n";
            Guard::init($dir);
            $ok = Guard::writeAtomic($dir . Guard::STATE_FILE, $php);
            Guard::reset();
            return $ok;
        } catch (Throwable $e) {
            rex_logger::logException($e);
            return false;
        }
    }

    /**
     * Übernimmt die Warteschlange des Guards: Ereignisse ins Protokoll (mit Berichten/fail2ban wie andere Treffer),
     * lokale Sperren in die Sperrliste. Danach wird das Abbild neu geschrieben.
     *
     * @return array{events: int, blocks: int}
     */
    public static function import(bool $export = true): array
    {
        $result = ['events' => 0, 'blocks' => 0];
        try {
            $dir = self::dir();
            $queueFile = $dir . Guard::QUEUE_FILE;
            if (!is_file($queueFile)) {
                return $result;
            }
            Guard::init($dir);

            // Warteschlange unter der Sperre abholen und leeren
            $raw = '';
            Guard::locked(static function () use ($queueFile, &$raw): void {
                $raw = (string) @file_get_contents($queueFile);
                @unlink($queueFile);
            });
            if ('' === $raw) {
                return $result;
            }

            $blockedIps = [];
            foreach (explode("\n", $raw) as $line) {
                if ('' === trim($line)) {
                    continue;
                }
                $event = json_decode($line, true);
                if (!is_array($event)) {
                    continue;
                }
                ++$result['events'];
                if (IntrusionPrevention::importGuardEvent($event)) {
                    ++$result['blocks'];
                }
                if (!empty($event['block_until']) && is_string($event['ip'] ?? null)) {
                    $blockedIps[Guard::canonical($event['ip'])] = true;
                }
            }

            if ($export) {
                self::export();
            }

            // Lokale Sperren, die jetzt in der Datenbank (und im Abbild) stehen bzw. verworfen wurden, entfernen
            if ($blockedIps !== []) {
                Guard::locked(static function () use ($blockedIps): void {
                    $pending = Guard::readJson(Guard::PENDING_FILE);
                    $pending = array_diff_key($pending, $blockedIps);
                    Guard::writeJson(Guard::PENDING_FILE, $pending);
                });
            }
            Guard::reset();
        } catch (Throwable $e) {
            rex_logger::logException($e);
        }
        return $result;
    }

    /**
     * Nach dem Entsperren einer Adresse in upkeep: lokale Sperre und Zähler des Guards verwerfen.
     */
    public static function forget(string $ip): void
    {
        try {
            if (!is_dir(self::dir())) {
                return;
            }
            Guard::init(self::dir());
            Guard::forget($ip);
        } catch (Throwable $e) {
            rex_logger::logException($e);
        }
    }

    /**
     * Zustand für die Einstellungsseite.
     *
     * @return array{active: bool, dir: string, generated: int, pending: int, queue_bytes: int}
     */
    public static function status(): array
    {
        $dir = self::dir();
        Guard::init($dir);
        $status = Guard::status();
        Guard::reset();
        return [
            'active' => self::isActive(),
            'dir' => $dir,
            'generated' => $status['generated'],
            'pending' => $status['pending'],
            'queue_bytes' => $status['queue_bytes'],
        ];
    }

    /**
     * @return array<string, mixed>
     */
    private static function buildState(): array
    {
        $addon = rex_addon::get('upkeep');
        $now = date('Y-m-d H:i:s');
        $settings = ClientIp::exportSettings();
        $ts = static fn ($v): int => $v ? (int) strtotime((string) $v) : 0;

        $allow = [];
        foreach (ClientIp::parseList((string) $addon->getConfig('allowed_ips', '')) as $entry) {
            if (ClientIp::isValidEntry($entry)) {
                $allow[] = [$entry, 0];
            }
        }
        $unlocked = [];
        $sql = rex_sql::factory();
        foreach ($sql->getArray('SELECT ip_address, ip_range, expires_at, category FROM ' . rex::getTable('upkeep_ips_positivliste') . ' WHERE status = 1 AND (expires_at IS NULL OR expires_at > ?) LIMIT 5000', [$now]) as $row) {
            $exp = $ts($row['expires_at']);
            $ip = trim((string) $row['ip_address']);
            if (IntrusionPrevention::SELF_UNLOCK_CATEGORY === (string) $row['category']) {
                if ('' !== $ip) {
                    $unlocked[Guard::canonical($ip)] = $exp;
                }
                continue;
            }
            foreach ([$ip, trim((string) $row['ip_range'])] as $entry) {
                if ('' !== $entry && ClientIp::isValidEntry($entry)) {
                    $allow[] = [$entry, $exp];
                }
            }
        }

        $blocked = [];
        $blockedCidr = [];
        $hasSource = true;
        try {
            $rows = $sql->getArray('SELECT ip_address, block_type, expires_at, reason, source FROM ' . rex::getTable('upkeep_ips_blocked_ips') . ' WHERE expires_at IS NULL OR expires_at > ? ORDER BY id DESC LIMIT ' . self::MAX_BLOCKS, [$now]);
        } catch (Throwable) {
            $hasSource = false;
            $rows = $sql->getArray('SELECT ip_address, block_type, expires_at, reason FROM ' . rex::getTable('upkeep_ips_blocked_ips') . ' WHERE expires_at IS NULL OR expires_at > ? ORDER BY id DESC LIMIT ' . self::MAX_BLOCKS, [$now]);
        }
        foreach ($rows as $row) {
            $ip = trim((string) $row['ip_address']);
            $exp = $ts($row['expires_at']);
            if (str_contains($ip, '/')) {
                if (ClientIp::isValidEntry($ip)) {
                    $blockedCidr[] = [$ip, $exp];
                }
                continue;
            }
            if (false === filter_var($ip, FILTER_VALIDATE_IP)) {
                continue;
            }
            // Selbst aufhebbar wie BlockPage::canSelfUnlock(): zeitlich begrenzt, automatisch, nicht kurz nach einer Selbst-Entsperrung
            $source = $hasSource ? (string) ($row['source'] ?? '') : '';
            $unlock = 'permanent' !== $row['block_type'] && 0 !== $exp && !in_array($source, ['manual', IntrusionPrevention::SOURCE_AFTER_UNLOCK], true);
            $blocked[Guard::canonical($ip)] = [$exp, $unlock, BlockPage::reasonCategory((string) $row['reason'])];
        }

        $page = ['css' => (string) @file_get_contents($addon->getAssetsPath('css/blockpage.css')), 'contact' => trim((string) $addon->getConfig('ips_contact_info', ''))];
        foreach (['de' => 'de_de', 'en' => 'en_gb'] as $lang => $locale) {
            $texts = [];
            foreach (['title', 'reason_blocked', 'reason_rate_limit', 'reason_suspicious', 'reason_spam', 'no_self_unlock', 'your_ip', 'time', 'contact', 'guard_unlock_text', 'guard_unlock_link'] as $key) {
                $texts[$key] = rex_i18n::rawMsgInLocale('upkeep_blockpage_' . $key, $locale);
            }
            $page[$lang] = $texts;
        }
        $customTitle = trim((string) $addon->getConfig('ips_block_title', ''));
        if ('' !== $customTitle && 'Zugriff verweigert' !== $customTitle) {
            $page['de']['title'] = $customTitle;
        }

        $serverPath = (string) (parse_url((string) rex::getServer(), PHP_URL_PATH) ?: '/');

        return [
            'v' => Guard::STATE_VERSION,
            'generated' => time(),
            'enabled' => true,
            'ips' => IntrusionPrevention::isActive(),
            'monitor' => IntrusionPrevention::isMonitorOnlyMode(),
            'trust' => $settings['trust'],
            'cdn_ranges' => $settings['cdn_ranges'],
            'allow' => $allow,
            'unlocked' => $unlocked,
            'blocked' => $blocked,
            'blocked_cidr' => $blockedCidr,
            'fail' => [
                'limit' => max(1, (int) $addon->getConfig('guard_fail_limit', 10)),
                'window' => max(10, (int) $addon->getConfig('guard_fail_window', 900)),
                'block' => max(60, (int) $addon->getConfig('guard_fail_block', 3600)),
            ],
            'unlock' => (int) $addon->getConfig('ips_unlock_max', 3) > 0,
            'unlock_url' => '/' . ltrim($serverPath, '/'),
            'page' => $page,
        ];
    }

    /**
     * Data-Ordner ist per .htaccess geschützt; zusätzlich im Unterordner, falls der Data-Ordner anders liegt.
     */
    private static function protectDir(string $dir): void
    {
        $file = $dir . '.htaccess';
        if (!is_file($file)) {
            rex_file::put($file, "<IfModule mod_authz_core.c>\n    Require all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\n    Order deny,allow\n    Deny from all\n</IfModule>\n");
        }
    }
}
