<?php

namespace KLXM\Upkeep;

use rex_file;
use rex_logger;
use rex_path;
use rex_socket;
use Throwable;

/**
 * Adressbereiche bekannter CDNs. Eingebaut in ClientIp::KNOWN_CDNS, aktualisierbar aus den
 * offiziellen Listen der Anbieter (Cronjob „IPS-Bereinigung“). Eine geladene Liste ersetzt die
 * eingebaute nur, wenn sie plausibel ist; sonst bleibt die eingebaute bzw. zuletzt geladene.
 */
final class CdnRanges
{
    private const SOURCES = [
        'Cloudflare' => [
            ['url' => 'https://www.cloudflare.com/ips-v4', 'format' => 'lines'],
            ['url' => 'https://www.cloudflare.com/ips-v6', 'format' => 'lines'],
        ],
        'Imperva (Incapsula)' => [
            ['url' => 'https://my.imperva.com/api/integration/v1/ips', 'format' => 'imperva'],
        ],
    ];

    /** Mindestanzahl Netze je Anbieter, damit eine geladene Liste übernommen wird */
    private const MIN_RANGES = 5;

    /** @var array<string, list<string>>|null */
    private static ?array $ranges = null;

    /**
     * @return array<string, list<string>>
     */
    public static function get(): array
    {
        if (self::$ranges !== null) {
            return self::$ranges;
        }
        $ranges = ClientIp::KNOWN_CDNS;
        try {
            $file = self::file();
            if (is_file($file)) {
                $data = json_decode((string) file_get_contents($file), true);
                if (is_array($data) && is_array($data['ranges'] ?? null)) {
                    foreach ($data['ranges'] as $name => $list) {
                        if (isset($ranges[$name]) && is_array($list) && self::isPlausible($list)) {
                            $ranges[$name] = array_values($list);
                        }
                    }
                }
            }
        } catch (Throwable) {
            // eingebaute Liste
        }
        return self::$ranges = $ranges;
    }

    /**
     * Lädt die Listen neu, wenn die gespeicherte fehlt oder älter als $maxAgeDays ist.
     */
    public static function updateIfOutdated(int $maxAgeDays = 7): bool
    {
        $file = self::file();
        if (is_file($file) && (int) @filemtime($file) > time() - $maxAgeDays * 86400) {
            return true;
        }
        return self::update();
    }

    /**
     * Lädt die offiziellen Listen. Anbieter, deren Liste nicht geladen werden kann oder unplausibel ist,
     * behalten die bisherige. true, wenn mindestens ein Anbieter aktualisiert wurde.
     */
    public static function update(): bool
    {
        $current = self::get();
        $updated = false;
        foreach (self::SOURCES as $name => $sources) {
            $list = [];
            foreach ($sources as $source) {
                $entries = self::fetch($source['url'], $source['format']);
                if ($entries === null) {
                    $list = [];
                    break;
                }
                array_push($list, ...$entries);
            }
            $list = array_values(array_unique($list));
            if (self::isPlausible($list)) {
                $current[$name] = $list;
                $updated = true;
            } else {
                rex_logger::factory()->log('warning', 'Upkeep: CDN address list for ' . $name . ' could not be updated, keeping the previous one');
            }
        }
        if ($updated) {
            rex_file::put(self::file(), (string) json_encode(['updated' => date('c'), 'ranges' => $current], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
            self::$ranges = $current;
        } else {
            // Nächster Versuch erst nach Ablauf der Frist
            @touch(self::file());
        }
        return $updated;
    }

    /**
     * Datum der zuletzt geladenen Liste, null = eingebaute Liste.
     */
    public static function lastUpdate(): ?string
    {
        $file = self::file();
        if (!is_file($file)) {
            return null;
        }
        $data = json_decode((string) file_get_contents($file), true);
        return is_array($data) && is_string($data['updated'] ?? null) ? $data['updated'] : null;
    }

    public static function reset(): void
    {
        self::$ranges = null;
    }

    /**
     * @return list<string>|null
     */
    private static function fetch(string $url, string $format): ?array
    {
        try {
            $socket = rex_socket::factoryUrl($url);
            $socket->setTimeout(15);
            $response = 'imperva' === $format
                ? $socket->doPost(['resp_format' => 'json'])
                : $socket->doGet();
            if (!$response->isOk()) {
                return null;
            }
            $body = $response->getBody();
            if (strlen($body) > 100000) {
                return null;
            }
            if ('imperva' === $format) {
                $data = json_decode($body, true);
                if (!is_array($data) || 0 !== (int) ($data['res'] ?? -1)) {
                    return null;
                }
                $entries = array_merge((array) ($data['ipRanges'] ?? []), (array) ($data['ipv6Ranges'] ?? []));
            } else {
                $entries = preg_split('/\R/', trim($body)) ?: [];
            }
            return array_values(array_filter(array_map(static fn ($e) => trim((string) $e), $entries), static fn ($e) => $e !== ''));
        } catch (Throwable $e) {
            rex_logger::logException($e);
            return null;
        }
    }

    /**
     * Nur gültige CIDR-Netze, nicht zu groß (IPv4 ab /8, IPv6 ab /16), genug Einträge.
     *
     * @param array<mixed> $list
     */
    private static function isPlausible(array $list): bool
    {
        if (count($list) < self::MIN_RANGES || count($list) > 500) {
            return false;
        }
        foreach ($list as $entry) {
            if (!is_string($entry) || !str_contains($entry, '/') || !ClientIp::isValidEntry($entry)) {
                return false;
            }
            [$subnet, $bits] = explode('/', $entry, 2);
            if ((int) $bits < (str_contains($subnet, ':') ? 16 : 8)) {
                return false;
            }
        }
        return true;
    }

    private static function file(): string
    {
        return rex_path::addonData('upkeep', 'cdn_ranges.json');
    }
}
