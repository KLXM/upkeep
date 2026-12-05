<?php

namespace KLXM\Upkeep;

use rex_addon;
use rex_i18n;
use rex_logger;
use rex_response;
use Throwable;

/**
 * Freundliche Antwort auf die Suche nach dem Anmeldebereich eines anderen CMS (optional, ips_probe_page).
 *
 * Wer auf einer REDAXO-Website /wp-admin oder /wp-login.php aufruft, findet dort nichts – die Anfrage richtet
 * keinen Schaden an. Statt einer schlichten 404-Seite gibt es dann eine kleine, animierte Seite: „Sie suchen
 * WordPress? Da müssen wir Sie enttäuschen.“ Welches System die Website verwendet, verrät sie nicht.
 *
 * Gezeigt wird die Seite nur bei Anfragen, die das IPS als mittleren Treffer einstuft und noch nicht sperrt
 * (siehe IntrusionPrevention::handleThreat()). Wiederholte Versuche sperren wie gewohnt. Status: 404.
 */
final class ProbePage
{
    /** Einstiegsseiten fremder CMS (Pfad, ohne Groß-/Kleinschreibung) → Name des Systems */
    private const ENTRY_POINTS = [
        '#/(?:wp-login\.php|wp-admin(?:/|$))#i' => 'WordPress',
        '#^/typo3(?:/|$)#i' => 'TYPO3',
        '#^/administrator(?:/|$)#i' => 'Joomla',
        '#^/user/login/?$#i' => 'Drupal',
    ];

    public static function isEnabled(): bool
    {
        return (bool) rex_addon::get('upkeep')->getConfig('ips_probe_page', false);
    }

    /**
     * Name des gesuchten Systems, wenn die Anfrage eine Einstiegsseite eines fremden CMS aufruft
     * (nur GET/HEAD und Seitenaufrufe, keine eingebetteten Dateien), sonst null.
     */
    public static function match(string $uri): ?string
    {
        $method = strtoupper((string) ($_SERVER['REQUEST_METHOD'] ?? 'GET'));
        if (!in_array($method, ['GET', 'HEAD'], true)) {
            return null;
        }
        $dest = strtolower(trim((string) ($_SERVER['HTTP_SEC_FETCH_DEST'] ?? '')));
        if ('' !== $dest && 'document' !== $dest) {
            return null;
        }
        $path = rawurldecode((string) (parse_url($uri, PHP_URL_PATH) ?? ''));
        foreach (self::ENTRY_POINTS as $regex => $cms) {
            if (preg_match($regex, $path)) {
                return $cms;
            }
        }
        return null;
    }

    /** Systeme, für die es eine Vorschau gibt */
    public static function systems(): array
    {
        return array_values(array_unique(self::ENTRY_POINTS));
    }

    /**
     * Sendet die Seite und beendet die Anfrage. Vorschau (Backend): Status 200 und ein Hinweis oben.
     */
    public static function send(string $cms, bool $preview = false): never
    {
        try {
            $html = self::render($cms, $preview);
        } catch (Throwable $e) {
            rex_logger::logException($e);
            $html = '<!doctype html><html><head><meta charset="utf-8"><title>404</title></head><body><h1>404</h1></body></html>';
        }

        rex_response::cleanOutputBuffers();
        if (!headers_sent()) {
            http_response_code($preview ? 200 : 404);
            header('Content-Type: text/html; charset=utf-8');
            header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
            header('X-Content-Type-Options: nosniff');
            header('X-Frame-Options: DENY');
            header('Referrer-Policy: no-referrer');
            header('X-Robots-Tag: noindex, nofollow');
            header("Content-Security-Policy: default-src 'none'; style-src 'self'; img-src 'self' data:; form-action 'none'; base-uri 'none'; frame-ancestors 'none'");
        }
        if ('HEAD' !== strtoupper((string) ($_SERVER['REQUEST_METHOD'] ?? 'GET'))) {
            echo $html;
        }
        exit;
    }

    private static function t(string $key, string $lang, string ...$replace): string
    {
        return rex_i18n::rawMsgInLocale('upkeep_probepage_' . $key, 'en' === $lang ? 'en_gb' : 'de_de', ...$replace);
    }

    private static function render(string $cms, bool $preview): string
    {
        $lang = BlockPage::detectLanguage();
        $e = static fn (string $s): string => htmlspecialchars($s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
        $cms = in_array($cms, self::systems(), true) ? $cms : 'WordPress';
        $script = str_replace('\\', '/', (string) ($_SERVER['SCRIPT_NAME'] ?? '/index.php'));
        $home = rtrim(dirname($script), '/') . '/';
        if (str_ends_with($home, '/redaxo/')) {
            $home = substr($home, 0, -7); // Vorschau aus dem Backend
        }

        $checks = [
            [self::t('check_login', $lang, $cms), self::t('check_login_result', $lang)],
            [self::t('check_plugins', $lang), self::t('check_plugins_result', $lang)],
            [self::t('check_visit', $lang), self::t('check_visit_result', $lang)],
        ];

        $h = [];
        $h[] = '<!doctype html>';
        $h[] = '<html lang="' . $e($lang) . '">';
        $h[] = '<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">';
        $h[] = '<meta name="robots" content="noindex, nofollow"><meta name="color-scheme" content="light dark">';
        $h[] = '<title>' . $e(self::t('title', $lang, $cms)) . '</title>';
        $h[] = '<link rel="stylesheet" href="' . $e(BlockPage::assetUrl('css/probepage.css')) . '">';
        $h[] = '</head><body class="upk-pp">';
        if ($preview) {
            $h[] = '<p class="upk-pp__preview">' . $e(self::t('preview', $lang)) . '</p>';
        }
        $h[] = '<main class="upk-pp__card" aria-labelledby="upk-pp-title">';
        $h[] = '<div class="upk-pp__scene" aria-hidden="true">'
            . '<div class="upk-pp__docs"><span></span><span></span><span></span></div>'
            . '<svg class="upk-pp__lens" viewBox="0 0 64 64" width="64" height="64" fill="none" stroke="currentColor" stroke-width="5" stroke-linecap="round">'
            . '<circle cx="26" cy="26" r="17"/><path d="M39 39l17 17"/></svg>'
            . '<span class="upk-pp__mark">?</span>'
            . '</div>';
        $h[] = '<h1 id="upk-pp-title" class="upk-pp__title">' . $e(self::t('title', $lang, $cms)) . '</h1>';
        $h[] = '<p class="upk-pp__lead">' . $e(self::t('lead', $lang, $cms)) . '</p>';
        $h[] = '<ul class="upk-pp__checks">';
        foreach ($checks as [$label, $result]) {
            $h[] = '<li><span class="upk-pp__label">' . $e($label) . '</span><span class="upk-pp__result">' . $e($result) . '</span></li>';
        }
        $h[] = '</ul>';
        $h[] = '<p class="upk-pp__secret">' . $e(self::t('secret', $lang)) . '</p>';
        $h[] = '<p class="upk-pp__text">' . $e(self::t('curious', $lang)) . '</p>';
        $h[] = '<p><a class="upk-pp__button" href="' . $e($home) . '">' . $e(self::t('home', $lang)) . '</a></p>';
        $h[] = '<p class="upk-pp__note">' . $e(self::t('note', $lang)) . '</p>';
        $h[] = '</main>';
        $h[] = '</body></html>';

        return implode("\n", $h);
    }
}
