<?php

namespace KLXM\Upkeep;

use rex_addon;
use Throwable;

// Diese Klasse wird auch ohne REDAXO geladen (standalone/guard.php): rex_addon nur innerhalb von try nutzen.

/**
 * Ermittelt die echte Client-IP.
 *
 * Proxy-Header (X-Forwarded-For, Forwarded, CF-Connecting-IP, Incap-Client-IP, X-Real-IP) werden
 * nur ausgewertet, wenn REMOTE_ADDR ein vertrauenswürdiger Proxy ist:
 * - Einträge in der Konfiguration `trusted_proxies` (IPs/CIDRs),
 * - die veröffentlichten Netze bekannter CDNs (`trust_known_cdns`, Standard an),
 * - Loopback, private Netze und die eigene Server-Adresse (`trust_private_proxies`, Standard an).
 * Sonst gilt immer REMOTE_ADDR.
 */
final class ClientIp
{
    /**
     * Veröffentlichte Adressbereiche, aus denen CDNs/WAFs die Website abrufen (eingebaute Liste,
     * CdnRanges lädt aktuelle Fassungen nach). Cloudflare: https://www.cloudflare.com/ips/ · Imperva: https://my.imperva.com/api/integration/v1/ips (Stand 2026-12).
     *
     * @var array<string, list<string>>
     */
    public const KNOWN_CDNS = [
        'Cloudflare' => [
            '173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22', '141.101.64.0/18', '108.162.192.0/18',
            '190.93.240.0/20', '188.114.96.0/20', '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13',
            '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22',
            '2400:cb00::/32', '2606:4700::/32', '2803:f800::/32', '2405:b500::/32', '2405:8100::/32', '2a06:98c0::/29', '2c0f:f248::/32',
        ],
        'Imperva (Incapsula)' => [
            '199.83.128.0/21', '198.143.32.0/19', '149.126.72.0/21', '103.28.248.0/22', '185.11.124.0/22', '192.230.64.0/18',
            '45.64.64.0/22', '107.154.0.0/16', '45.60.0.0/16', '45.223.0.0/16', '131.125.128.0/17',
            '2a02:e980::/29',
        ],
    ];

    /** Kopfzeile mit der Besucher-Adresse, die das jeweilige CDN selbst setzt (Clients können sie nicht vorgeben) */
    private const CDN_HEADERS = [
        'Cloudflare' => 'HTTP_CF_CONNECTING_IP',
        'Imperva (Incapsula)' => 'HTTP_INCAP_CLIENT_IP',
    ];

    /** Loopback, private und Unique-Local-Netze */
    public const PRIVATE_RANGES = [
        '127.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', '::1/128', 'fc00::/7',
    ];

    /** Kopfzeilen, mit denen Proxys die Adresse des Besuchers weitergeben */
    private const FORWARD_HEADERS = [
        'HTTP_X_FORWARDED_FOR', 'HTTP_FORWARDED', 'HTTP_CF_CONNECTING_IP', 'HTTP_INCAP_CLIENT_IP', 'HTTP_TRUE_CLIENT_IP', 'HTTP_X_REAL_IP',
    ];

    private static ?string $cached = null;

    /**
     * Liefert die Client-IP (pro Request gecacht).
     */
    public static function get(): string
    {
        if (self::$cached !== null) {
            return self::$cached;
        }

        $remote = self::normalize((string) ($_SERVER['REMOTE_ADDR'] ?? ''));
        if ($remote === '') {
            // CLI oder unbekannt
            return self::$cached = '0.0.0.0';
        }

        $ip = $remote;
        if (self::isLocalProxy($remote)) {
            $ip = self::fromForwardedHeaders($remote);
        }

        // Bekanntes CDN (direkt oder hinter einem eigenen Proxy): nur die Kopfzeile, die das CDN selbst setzt.
        // X-Forwarded-For wird hier nicht ausgewertet – über CDN-Dienste wie Workers ließe sie sich fälschen.
        if (self::trustConfig()['cdn'] && null !== ($cdn = self::knownCdn($ip))) {
            $value = self::normalize((string) ($_SERVER[self::CDN_HEADERS[$cdn]] ?? ''));
            if ($value !== '' && self::knownCdn($value) === null) {
                $ip = $value;
            }
        }

        return self::$cached = $ip;
    }

    /**
     * Client-IP aus den Kopfzeilen hinter einem eingetragenen oder lokalen Proxy.
     */
    private static function fromForwardedHeaders(string $remote): string
    {
        // Kette von rechts durchlaufen, eigene Proxys überspringen
        $chain = self::forwardedChain();
        for ($i = count($chain) - 1; $i >= 0; --$i) {
            if (!self::isLocalProxy($chain[$i])) {
                return $chain[$i];
            }
        }

        // Alle Einträge sind Proxies: linkesten gültigen Eintrag nehmen
        if ($chain !== []) {
            return $chain[0];
        }

        // Einzelwert-Header
        foreach (['HTTP_CF_CONNECTING_IP', 'HTTP_INCAP_CLIENT_IP', 'HTTP_TRUE_CLIENT_IP', 'HTTP_X_REAL_IP'] as $header) {
            $value = self::normalize((string) ($_SERVER[$header] ?? ''));
            if ($value !== '') {
                return $value;
            }
        }

        return $remote;
    }

    /**
     * Setzt den Cache zurück (Tests, Konfigurationsänderung).
     */
    public static function reset(): void
    {
        self::$cached = null;
        self::$trustedCache = null;
    }

    /**
     * Ist die Adresse ein vertrauenswürdiger Proxy (eingetragen, bekanntes CDN, lokal/privat)?
     * Solche Adressen werden nie als Besucher gesperrt – sonst träfe die Sperre alle Besucher dahinter.
     */
    public static function isTrustedProxy(string $ip): bool
    {
        return self::isLocalProxy($ip) || (self::trustConfig()['cdn'] && self::knownCdn($ip) !== null);
    }

    /**
     * Eingetragener Proxy oder (falls erlaubt) Loopback/privates Netz/eigene Server-Adresse.
     */
    private static function isLocalProxy(string $ip): bool
    {
        $ip = self::normalize($ip);
        if ($ip === '') {
            return false;
        }
        $config = self::trustConfig();
        if ($config['list'] !== [] && self::inList($ip, $config['list'])) {
            return true;
        }
        if ($config['private']) {
            if (self::inList($ip, self::PRIVATE_RANGES)) {
                return true;
            }
            $server = self::normalize((string) ($_SERVER['SERVER_ADDR'] ?? ''));
            if ($server !== '' && inet_pton($server) === inet_pton($ip)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Überschneidet sich ein CIDR-Bereich mit einem eingetragenen Proxy oder einem bekannten CDN?
     * Liefert den Treffer (Eintrag bzw. CDN-Name), sonst null.
     */
    public static function rangeOverlapsProxy(string $cidr): ?string
    {
        if (!str_contains($cidr, '/') || !self::isValidEntry($cidr)) {
            return null;
        }
        $config = self::trustConfig();
        $candidates = [];
        foreach ($config['list'] as $entry) {
            $candidates[] = [$entry, $entry];
        }
        if ($config['cdn']) {
            foreach (self::cdnRanges() as $name => $ranges) {
                foreach ($ranges as $range) {
                    $candidates[] = [$range, $name];
                }
            }
        }
        [$net] = explode('/', $cidr, 2);
        foreach ($candidates as [$entry, $label]) {
            $entryNet = explode('/', $entry, 2)[0];
            // Zwei CIDR-Bereiche überschneiden sich genau dann, wenn einer den anderen enthält
            if (self::inCidr($net, $entry) || (str_contains($entry, '/') ? self::inCidr($entryNet, $cidr) : self::inCidr($entry, $cidr))) {
                return $label;
            }
        }
        return null;
    }

    /**
     * Name des bekannten CDN, zu dem die Adresse gehört, sonst null.
     */
    public static function knownCdn(string $ip): ?string
    {
        if (self::normalize($ip) === '') {
            return null;
        }
        foreach (self::cdnRanges() as $name => $ranges) {
            if (self::inList($ip, $ranges)) {
                return $name;
            }
        }
        return null;
    }

    /**
     * Prüft die aktuelle Anfrage: Sie trägt Proxy-Kopfzeilen, REMOTE_ADDR ist aber kein vertrauenswürdiger Proxy.
     * Dann sieht Upkeep alle Besucher unter der Adresse des Proxys und würde ihn sperren.
     *
     * @return array{ip: string, header: string}|null
     */
    public static function untrustedProxyHint(): ?array
    {
        $remote = self::normalize((string) ($_SERVER['REMOTE_ADDR'] ?? ''));
        if ($remote === '' || self::isTrustedProxy($remote)) {
            return null;
        }
        foreach (self::FORWARD_HEADERS as $header) {
            if (empty($_SERVER[$header])) {
                continue;
            }
            // Webserver-Proxy davor (z. B. nginx vor Apache mit mod_remoteip): REMOTE_ADDR ist schon die Besucher-IP,
            // die Kopfzeile nennt dieselbe Adresse – kein unbekannter Proxy.
            if (self::forwardedEqualsRemote((string) $_SERVER[$header], $remote)) {
                continue;
            }
            return ['ip' => $remote, 'header' => str_replace(' ', '-', ucwords(strtolower(str_replace('_', ' ', substr($header, 5)))))];
        }
        return null;
    }

    /** Nennt die Kopfzeile (letzter Eintrag, auch „Forwarded: for=…“) dieselbe Adresse wie REMOTE_ADDR? */
    private static function forwardedEqualsRemote(string $value, string $remote): bool
    {
        $parts = array_values(array_filter(array_map('trim', explode(',', $value)), static fn ($p) => '' !== $p));
        $last = (string) end($parts);
        if (preg_match('/for="?\[?([^\]";]+)/i', $last, $m)) {
            $last = $m[1];
        }
        $last = self::normalize(preg_replace('/^(\d+\.\d+\.\d+\.\d+):\d+$/', '$1', $last) ?? $last);
        return '' !== $last && false !== @inet_pton($last) && inet_pton($last) === @inet_pton($remote);
    }

    /**
     * Prüft, ob eine IP in einer Liste (IPs oder CIDR-Bereiche, IPv4 + IPv6) enthalten ist.
     *
     * @param array<int, string>|string $list
     */
    public static function inList(string $ip, array|string $list): bool
    {
        $ip = self::normalize($ip);
        if ($ip === '') {
            return false;
        }
        $entries = is_array($list) ? $list : self::parseList($list);
        foreach ($entries as $entry) {
            $entry = trim((string) $entry);
            if ($entry === '') {
                continue;
            }
            if (str_contains($entry, '/')) {
                if (self::inCidr($ip, $entry)) {
                    return true;
                }
                continue;
            }
            $normalized = self::normalize($entry);
            if ($normalized !== '' && inet_pton($normalized) === inet_pton($ip)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Prüft, ob eine IP in einem CIDR-Bereich liegt (IPv4 und IPv6).
     */
    public static function inCidr(string $ip, string $cidr): bool
    {
        if (!str_contains($cidr, '/')) {
            return false;
        }
        [$subnet, $bits] = explode('/', $cidr, 2);
        $ipBin = @inet_pton(trim($ip));
        $subnetBin = @inet_pton(trim($subnet));
        if ($ipBin === false || $subnetBin === false || strlen($ipBin) !== strlen($subnetBin)) {
            return false;
        }
        if (!ctype_digit(trim($bits))) {
            return false;
        }
        $bits = (int) $bits;
        $maxBits = strlen($ipBin) * 8;
        if ($bits < 0 || $bits > $maxBits) {
            return false;
        }
        $fullBytes = intdiv($bits, 8);
        $remainder = $bits % 8;
        if ($fullBytes > 0 && substr($ipBin, 0, $fullBytes) !== substr($subnetBin, 0, $fullBytes)) {
            return false;
        }
        if ($remainder === 0) {
            return true;
        }
        $mask = (0xFF << (8 - $remainder)) & 0xFF;
        return (ord($ipBin[$fullBytes]) & $mask) === (ord($subnetBin[$fullBytes]) & $mask);
    }

    /**
     * Ist ein CIDR-Bereich für die Positivliste zu groß? Höchstens /16 (IPv4) bzw. /32 (IPv6).
     * Einzelne Adressen sind nie zu groß.
     */
    public static function isTooWideRange(string $entry): bool
    {
        $entry = trim($entry);
        if (!str_contains($entry, '/')) {
            return false;
        }
        [$subnet, $bits] = explode('/', $entry, 2);
        if (!ctype_digit($bits)) {
            return false;
        }
        return (int) $bits < (str_contains($subnet, ':') ? 32 : 16);
    }

    /**
     * Schlüssel für Zähler und Bremsen: IPv4 einzeln, IPv6 als /64-Netz.
     * Ein IPv6-Anschluss bekommt meist ein ganzes /64 – sonst ließe sich jede Grenze
     * durch Wechsel der Adresse innerhalb des eigenen Netzes umgehen.
     */
    public static function bucket(string $ip): string
    {
        $ip = self::normalize($ip);
        if ($ip === '') {
            return '0.0.0.0';
        }
        if (!str_contains($ip, ':')) {
            return $ip;
        }
        $bin = @inet_pton($ip);
        if ($bin === false || strlen($bin) !== 16) {
            return $ip;
        }
        $net = inet_ntop(substr($bin, 0, 8) . str_repeat("\0", 8));
        return ($net !== false ? $net : $ip) . '/64';
    }

    /**
     * Zerlegt eine Liste (Zeilenumbruch, Komma, Semikolon oder Leerzeichen getrennt).
     *
     * @return array<int, string>
     */
    public static function parseList(string $list): array
    {
        $parts = preg_split('/[\s,;]+/', $list) ?: [];
        return array_values(array_filter(array_map('trim', $parts), static fn ($v) => $v !== ''));
    }

    /**
     * Prüft, ob ein Listeneintrag eine gültige IP oder ein gültiger CIDR-Bereich ist.
     */
    public static function isValidEntry(string $entry): bool
    {
        $entry = trim($entry);
        if (str_contains($entry, '/')) {
            [$subnet, $bits] = explode('/', $entry, 2);
            if (filter_var($subnet, FILTER_VALIDATE_IP) === false || !ctype_digit($bits)) {
                return false;
            }
            $max = str_contains($subnet, ':') ? 128 : 32;
            return (int) $bits <= $max;
        }
        return filter_var($entry, FILTER_VALIDATE_IP) !== false;
    }

    /**
     * Aktuelle CDN-Listen; die eingebaute, falls CdnRanges (z. B. mitten im Update) nicht ladbar ist.
     *
     * @return array<string, list<string>>
     */
    private static function cdnRanges(): array
    {
        if (self::$cdnOverride !== null) {
            return self::$cdnOverride;
        }
        return class_exists(CdnRanges::class) ? CdnRanges::get() : self::KNOWN_CDNS;
    }

    /** @var array{list: array<int, string>, cdn: bool, private: bool}|null */
    private static ?array $trustedCache = null;

    /** Fest vorgegebene Einstellungen (Guard ohne REDAXO), sonst null = aus der AddOn-Konfiguration */
    private static ?array $trustOverride = null;

    /** @var array<string, list<string>>|null */
    private static ?array $cdnOverride = null;

    /**
     * Gibt Proxy-Vertrauen und CDN-Listen fest vor – für den Guard, der ohne REDAXO läuft
     * und den Stand aus dem exportierten Abbild liest. Setzt den Cache zurück.
     *
     * @param array{list?: array<int, string>, cdn?: bool, private?: bool} $trust
     * @param array<string, list<string>>|null $cdnRanges null = eingebaute bzw. geladene Listen
     */
    public static function configure(array $trust, ?array $cdnRanges = null): void
    {
        self::$trustOverride = [
            'list' => array_values(array_map('strval', (array) ($trust['list'] ?? []))),
            'cdn' => (bool) ($trust['cdn'] ?? true),
            'private' => (bool) ($trust['private'] ?? true),
        ];
        self::$cdnOverride = $cdnRanges;
        self::reset();
    }

    /**
     * Aktuelle Einstellungen für das Abbild des Guards.
     *
     * @return array{trust: array{list: array<int, string>, cdn: bool, private: bool}, cdn_ranges: array<string, list<string>>}
     */
    public static function exportSettings(): array
    {
        return ['trust' => self::trustConfig(), 'cdn_ranges' => self::cdnRanges()];
    }

    /**
     * @return array{list: array<int, string>, cdn: bool, private: bool}
     */
    private static function trustConfig(): array
    {
        if (self::$trustedCache !== null) {
            return self::$trustedCache;
        }
        if (self::$trustOverride !== null) {
            return self::$trustedCache = self::$trustOverride;
        }
        try {
            $addon = rex_addon::get('upkeep');
            $raw = $addon->getConfig('trusted_proxies', '');
            if (is_array($raw)) {
                $raw = implode("\n", $raw);
            }
            return self::$trustedCache = [
                'list' => self::parseList((string) $raw),
                'cdn' => (bool) $addon->getConfig('trust_known_cdns', 1),
                'private' => (bool) $addon->getConfig('trust_private_proxies', 1),
            ];
        } catch (Throwable) {
            return ['list' => [], 'cdn' => false, 'private' => false];
        }
    }

    /**
     * Liefert die IP-Kette aus X-Forwarded-For bzw. Forwarded (links = Client).
     *
     * @return array<int, string>
     */
    private static function forwardedChain(): array
    {
        $chain = [];
        $xff = (string) ($_SERVER['HTTP_X_FORWARDED_FOR'] ?? '');
        if ($xff !== '') {
            foreach (explode(',', $xff) as $part) {
                $ip = self::normalize($part);
                if ($ip !== '') {
                    $chain[] = $ip;
                }
            }
        } elseif (!empty($_SERVER['HTTP_FORWARDED'])) {
            if (preg_match_all('/for=("?)\[?([^\]";,\s]+)\]?\1/i', (string) $_SERVER['HTTP_FORWARDED'], $m)) {
                foreach ($m[2] as $part) {
                    $ip = self::normalize($part);
                    if ($ip !== '') {
                        $chain[] = $ip;
                    }
                }
            }
        }
        // Einzelwert-Header von Cloudflare hat Vorrang vor fehlender Kette
        if ($chain === [] && !empty($_SERVER['HTTP_CF_CONNECTING_IP'])) {
            $ip = self::normalize((string) $_SERVER['HTTP_CF_CONNECTING_IP']);
            if ($ip !== '') {
                $chain[] = $ip;
            }
        }
        return $chain;
    }

    /**
     * Bereinigt eine IP (Port, Klammern, Leerzeichen) und validiert sie.
     */
    private static function normalize(string $value): string
    {
        $value = trim($value, " \t\n\r\0\x0B\"");
        if ($value === '') {
            return '';
        }
        // [IPv6]:port
        if (preg_match('/^\[([0-9a-f:.]+)\](?::\d+)?$/i', $value, $m)) {
            $value = $m[1];
        } elseif (substr_count($value, ':') === 1 && preg_match('/^([0-9.]+):\d+$/', $value, $m)) {
            // IPv4:port
            $value = $m[1];
        }
        if (filter_var($value, FILTER_VALIDATE_IP) === false) {
            return '';
        }
        // IPv4-mapped IPv6 vereinfachen
        if (stripos($value, '::ffff:') === 0) {
            $v4 = substr($value, 7);
            if (filter_var($v4, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
                return $v4;
            }
        }
        return $value;
    }
}
