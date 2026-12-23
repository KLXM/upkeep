<?php

namespace KLXM\Upkeep;

use rex_addon;
use rex_csrf_token;

/**
 * Kleine Bausteine für die Backend-Oberfläche (gruppierte Listen, Schalter, Kacheln).
 * Alle Texte werden hier escaped – Aufrufer übergeben Rohtext, nur $html-Parameter sind fertiges HTML.
 */
final class Ui
{
    public static function t(string $key, string ...$args): string
    {
        return \rex_i18n::rawMsg($key, ...$args);
    }

    public static function icon(string $fa, string $color, string $extraClass = ''): string
    {
        return '<span class="upk-row-icon upk-c-' . rex_escape($color) . ($extraClass ? ' ' . rex_escape($extraClass) : '') . '" aria-hidden="true"><i class="rex-icon fa ' . rex_escape($fa) . '"></i></span>';
    }

    public static function badge(string $text, string $variant = 'muted'): string
    {
        return '<span class="upk-badge upk-badge--' . rex_escape($variant) . '">' . rex_escape($text) . '</span>';
    }

    /** Eine Zeile: Beschriftung links, Bedienelement rechts */
    public static function row(string $label, string $controlHtml, string $help = '', string $forId = '', string $iconHtml = '', bool $stack = false): string
    {
        $labelTag = '' !== $forId
            ? '<label for="' . rex_escape($forId) . '">' . rex_escape($label) . '</label>'
            : '<strong>' . rex_escape($label) . '</strong>';
        return '<div class="upk-row' . ($stack ? ' upk-row--stack' : '') . '">'
            . $iconHtml
            . '<div class="upk-row-label">' . $labelTag . ('' !== $help ? '<small>' . rex_escape($help) . '</small>' : '') . '</div>'
            . '<div class="upk-row-control">' . $controlHtml . '</div>'
            . '</div>';
    }

    /** @param list<string> $rowsHtml */
    public static function group(string $title, array $rowsHtml, string $note = ''): string
    {
        $rowsHtml = array_filter($rowsHtml, static fn ($r) => '' !== $r);
        if (!$rowsHtml) {
            return '';
        }
        return ('' !== $title ? '<h3 class="upk-group-title">' . rex_escape($title) . '</h3>' : '')
            . '<div class="upk-group">' . implode('', $rowsHtml) . '</div>'
            . ('' !== $note ? '<p class="upk-group-note">' . rex_escape($note) . '</p>' : '');
    }

    public static function switch(string $name, bool $checked, string $id = '', bool $disabled = false, string $label = ''): string
    {
        $id = $id ?: 'upk-' . preg_replace('/[^a-z0-9_-]/i', '-', $name);
        return '<span class="upk-switch">'
            . '<input type="hidden" name="' . rex_escape($name) . '" value="0">'
            . '<input type="checkbox" role="switch" id="' . rex_escape($id) . '" name="' . rex_escape($name) . '" value="1"'
            . ($checked ? ' checked' : '') . ($disabled ? ' disabled' : '')
            . ('' !== $label ? ' aria-label="' . rex_escape($label) . '"' : '') . '>'
            . '<span></span></span>';
    }

    /** Formular mit einem Knopf (POST + CSRF) – für Aktionen in Listen und Kacheln. $url kommt fertig escaped aus rex_url. */
    public static function postButton(string $action, string $label, string $tokenName, array $extra = [], string $btnClass = 'btn-default btn-xs', string $confirm = '', string $faIcon = '', string $url = ''): string
    {
        $html = '<form method="post" class="upk-inline-form"' . ('' !== $url ? ' action="' . $url . '"' : '') . '>'
            . rex_csrf_token::factory($tokenName)->getHiddenField()
            . '<input type="hidden" name="upk_action" value="' . rex_escape($action) . '">';
        foreach ($extra as $k => $v) {
            $html .= '<input type="hidden" name="' . rex_escape((string) $k) . '" value="' . rex_escape((string) $v) . '">';
        }
        $html .= '<button type="submit" class="btn ' . rex_escape($btnClass) . '"' . ('' !== $confirm ? ' data-confirm="' . rex_escape($confirm) . '"' : '') . '>'
            . ('' !== $faIcon ? '<i class="rex-icon fa ' . rex_escape($faIcon) . '" aria-hidden="true"></i> ' : '')
            . rex_escape($label) . '</button></form>';
        return $html;
    }

    /** Kachel für die Übersicht */
    public static function tile(string $title, string $iconHtml, string $bodyHtml, string $footHtml = '', string $extraClass = ''): string
    {
        return '<section class="upk-tile' . ($extraClass ? ' ' . rex_escape($extraClass) : '') . '">'
            . '<div class="upk-tile-head">' . $iconHtml . '<h3>' . rex_escape($title) . '</h3></div>'
            . $bodyHtml
            . ('' !== $footHtml ? '<div class="upk-tile-foot">' . $footHtml . '</div>' : '')
            . '</section>';
    }

    /** Kopf einer Seite: Symbol, Titel, eine Zeile Einleitung, rechts Status und Aktionen ($actionsHtml ist fertiges HTML) */
    public static function hero(string $title, string $intro, string $iconHtml, string $actionsHtml = ''): string
    {
        return '<div class="upk-hero"><div class="upk-hero-main">' . $iconHtml
            . '<div><h2>' . rex_escape($title) . '</h2>' . ('' !== $intro ? '<p>' . rex_escape($intro) . '</p>' : '') . '</div></div>'
            . ('' !== $actionsHtml ? '<div class="upk-hero-actions">' . $actionsHtml . '</div>' : '')
            . '</div>';
    }

    /**
     * Umschalter als Segment-Leiste (statt Bootstrap-Tabs).
     *
     * @param array<string, array{0: string, 1: string}> $items key => [Beschriftung, URL (fertig escaped aus rex_url)]
     */
    public static function segmented(array $items, string $active, string $ariaLabel): string
    {
        $html = '<nav class="upk-segmented" aria-label="' . rex_escape($ariaLabel) . '">';
        foreach ($items as $key => [$label, $url]) {
            $html .= (string) $key === $active
                ? '<a class="active" aria-current="page" href="' . $url . '">' . rex_escape($label) . '</a>'
                : '<a href="' . $url . '">' . rex_escape($label) . '</a>';
        }
        return $html . '</nav>';
    }

    /** Seitenzahlen als kleine Segment-Leiste. $link liefert die fertig escapte URL zu einer Seite. */
    public static function pager(int $current, int $pages, callable $link): string
    {
        if ($pages <= 1) {
            return '';
        }
        $html = '<nav class="upk-segmented upk-segmented--pager" aria-label="' . rex_escape(self::t('upkeep_list_pages')) . '">';
        $html .= $current > 1
            ? '<a href="' . $link($current - 1) . '" aria-label="' . rex_escape(self::t('upkeep_previous')) . '">&lsaquo;</a>'
            : '<span class="disabled" aria-hidden="true">&lsaquo;</span>';
        for ($i = max(1, $current - 3); $i <= min($pages, $current + 3); ++$i) {
            $html .= $i === $current
                ? '<a class="active" aria-current="page" href="' . $link($i) . '">' . $i . '</a>'
                : '<a href="' . $link($i) . '">' . $i . '</a>';
        }
        $html .= $current < $pages
            ? '<a href="' . $link($current + 1) . '" aria-label="' . rex_escape(self::t('upkeep_next')) . '">&rsaquo;</a>'
            : '<span class="disabled" aria-hidden="true">&rsaquo;</span>';
        return $html . '</nav>';
    }

    /** Leerer Zustand: Symbol und ein Satz */
    public static function emptyState(string $text, string $fa = 'fa-check'): string
    {
        return '<div class="upk-empty"><i class="rex-icon fa ' . rex_escape($fa) . '" aria-hidden="true"></i>' . rex_escape($text) . '</div>';
    }

    /** Schweregrad als Kennzeichen (kritisch/hoch = rot, mittel = gelb, niedrig = blau) */
    public static function severity(string $severity): string
    {
        $variant = match ($severity) {
            'critical', 'high' => 'danger',
            'medium' => 'warn',
            'low' => 'info',
            default => 'muted',
        };
        $label = in_array($severity, ['low', 'medium', 'high', 'critical'], true) ? self::t('upkeep_ips_severity_' . $severity) : ('' !== $severity ? $severity : '–');
        return self::badge($label, $variant);
    }

    /** Status aktiv/inaktiv als Kennzeichen */
    public static function status(bool $on): string
    {
        return $on ? self::badge(self::t('upkeep_active'), 'ok') : self::badge(self::t('upkeep_inactive'), 'muted');
    }

    /** Kennzeichen „Schutz ein/aus“ und „Nur beobachten“ für die Köpfe der Schutz-Seiten */
    public static function ipsBadges(): string
    {
        $addon = rex_addon::get('upkeep');
        $on = (bool) $addon->getConfig('ips_active', false);
        $html = self::badge(self::t($on ? 'upkeep_list_ips_on' : 'upkeep_list_ips_off'), $on ? 'ok' : 'danger');
        if ($on && $addon->getConfig('ips_monitor_only', false)) {
            $html .= ' ' . self::badge(self::t('upkeep_set_ips_monitor_only'), 'info');
        }
        return $html;
    }

    /** Deutlicher Hinweis unter dem Kopf der Schutz-Seiten, wenn der Schutz aus ist oder nur beobachtet */
    public static function ipsNotice(): string
    {
        $addon = rex_addon::get('upkeep');
        if (!$addon->getConfig('ips_active', false)) {
            $key = 'upkeep_ips_notice_off';
        } elseif ($addon->getConfig('ips_monitor_only', false)) {
            $key = 'upkeep_ips_notice_monitor';
        } else {
            return '';
        }
        $html = '<strong>' . rex_escape(self::t($key . '_title')) . '</strong> ' . rex_escape(self::t($key . '_text'));
        if (\rex::requireUser()->isAdmin()) {
            $html .= ' <a href="' . \rex_url::backendPage('upkeep/settings', ['section' => 'ips']) . '">' . rex_escape(self::t('upkeep_ips_notice_settings')) . '</a>';
        }
        return 'upkeep_ips_notice_off' === $key ? \rex_view::warning($html) : \rex_view::info($html);
    }

    /** Titel über einer Liste, optional mit Anzahl */
    public static function listTitle(string $title, ?int $count = null): string
    {
        return '<h3 class="upk-group-title">' . rex_escape($title)
            . (null !== $count ? ' <span class="upk-count">' . $count . '</span>' : '') . '</h3>';
    }

    /** Zelle einer .upk-table mit Beschriftung für die Kartenansicht auf dem Handy ($html ist fertiges HTML) */
    public static function td(string $label, string $html, string $class = ''): string
    {
        return '<td data-label="' . rex_escape($label) . '"' . ('' !== $class ? ' class="' . rex_escape($class) . '"' : '') . '>' . $html . '</td>';
    }

    public static function date(int $timestamp): string
    {
        return $timestamp > 0 ? \rex_formatter::intlDateTime($timestamp, [\IntlDateFormatter::MEDIUM, \IntlDateFormatter::SHORT]) : '–';
    }

    /**
     * Wartungsbereich: Seitenleiste (Status, Domains, Weiterleitungen) mit Zustand je Eintrag, daneben der Inhalt.
     */
    public static function maintenanceLayout(string $content): string
    {
        $visible = (array) \rex::getProperty('upkeep_maintenance_nav', []);
        $current = (string) \rex_be_controller::getCurrentPagePart(3);
        $addon = rex_addon::get('upkeep');
        $planned = array_filter(['frontend' => Upkeep::getSchedule('frontend'), 'backend' => Upkeep::getSchedule('backend')], static fn (array $p) => $p['start'] > 0 || $p['end'] > 0);
        $next = null;
        foreach ($planned as $p) {
            $ts = $p['start'] > 0 ? $p['start'] : $p['end'];
            $next = null === $next || $ts < $next[0] ? [$ts, $p['start'] > 0] : $next;
        }
        $ips = array_filter(array_map('trim', preg_split('/[\r\n,]+/', (string) $addon->getConfig('allowed_ips', '')) ?: []));
        $access = count($ips) + (int) Upkeep::hasFrontendPassword() + (int) (bool) $addon->getConfig('bypass_logged_in', true) + (int) (bool) $addon->getConfig('allow_bypass_param', false);
        // Schlüssel => [Icon, Farbe, Zustand (null = kein Punkt), Kurztext]
        $items = [
            'status' => ['fa-power-off', 'red', (bool) $addon->getConfig('frontend_active', false) || (bool) $addon->getConfig('backend_active', false), self::maintenanceStateText()],
            'domains' => ['fa-sitemap', 'blue', null, self::domainScopeText()],
            'schedule' => ['fa-clock-o', 'teal', null !== $next, null === $next
                ? \rex_i18n::rawMsg('upkeep_maint_nav_schedule_none')
                : \rex_i18n::rawMsg($next[1] ? 'upkeep_maint_nav_schedule_from' : 'upkeep_maint_nav_schedule_until', date('d.m. H:i', $next[0]))],
            'page' => ['fa-paint-brush', 'purple', null, \rex_i18n::rawMsg('upkeep_maint_nav_page_text', (string) $addon->getConfig('http_status_code', '503'))],
            'access' => ['fa-key', 'green', null, \rex_i18n::rawMsg('upkeep_maint_nav_access_count', (string) $access)],
            '-' => null,
            'redirects' => ['fa-share', 'indigo', (bool) $addon->getConfig('domain_mapping_active', false), ''],
        ];
        $nav = '';
        foreach ($items as $key => $item) {
            if (null === $item) {
                $nav .= '' !== $nav ? '<div class="upk-sidebar-sep"></div>' : '';
                continue;
            }
            [$icon, $color, $on, $text] = $item;
            if (!in_array($key, $visible, true)) {
                continue;
            }
            $state = null === $on ? '' : '<span class="upk-state' . ($on ? ' upk-state--on' : '') . '" aria-hidden="true"></span>';
            $nav .= '<a href="' . \rex_url::backendPage('upkeep/maintenance/' . $key) . '"' . ($key === $current ? ' class="active" aria-current="page"' : '') . '>'
                . self::icon($icon, $color) . '<span>' . rex_escape(\rex_i18n::rawMsg('upkeep_nav_maintenance_' . $key))
                . ('' !== $text ? '<small>' . rex_escape($text) . '</small>' : '') . '</span>' . $state . '</a>';
        }
        $nav = (string) preg_replace('~<div class="upk-sidebar-sep"></div>$~', '', $nav);
        if ('' === $nav) {
            return $content;
        }
        return '<div class="upk-settings"><nav class="upk-sidebar" aria-label="' . rex_escape(\rex_i18n::rawMsg('upkeep_nav_maintenance')) . '">' . $nav . '</nav>'
            . '<div class="upk-settings-main">' . $content . '</div></div>';
    }

    /** Kopf eines Wartungsabschnitts (wie bei den Einstellungen): Icon, Titel, Beschreibung */
    public static function maintenanceHead(string $key): string
    {
        $icons = ['status' => ['fa-power-off', 'red'], 'domains' => ['fa-sitemap', 'blue'], 'schedule' => ['fa-clock-o', 'teal'], 'page' => ['fa-paint-brush', 'purple'], 'access' => ['fa-key', 'green']];
        [$icon, $color] = $icons[$key] ?? ['fa-wrench', 'gray'];
        return '<div class="upk-settings-head">' . self::icon($icon, $color)
            . '<div><h2>' . rex_escape(\rex_i18n::rawMsg('upkeep_nav_maintenance_' . $key)) . '</h2><p>' . rex_escape(\rex_i18n::rawMsg('upkeep_maint_' . $key . '_desc')) . '</p></div></div>';
    }

    /** Kurztext für die Seitenleiste: „Website gesperrt“, „Backend gesperrt“, „Website und Backend gesperrt“ oder „Alles offen“ */
    public static function maintenanceStateText(): string
    {
        $addon = rex_addon::get('upkeep');
        $f = (bool) $addon->getConfig('frontend_active', false);
        $b = (bool) $addon->getConfig('backend_active', false);
        return \rex_i18n::rawMsg('upkeep_maint_nav_state_' . ($f ? ($b ? 'both' : 'frontend') : ($b ? 'backend' : 'none')));
    }

    /** Kurzbeschreibung, für welche Domains die Website-Wartung gilt, z. B. „alle 3 Domains“ oder „2 von 3 Domains“ */
    public static function domainScopeText(): string
    {
        $domains = Upkeep::maintenanceDomains();
        if (count($domains) <= 1) {
            return 1 === count($domains) ? $domains[0] : '';
        }
        $locked = Upkeep::lockedDomains();
        return null === $locked
            ? \rex_i18n::rawMsg('upkeep_maint_domains_scope_all', (string) count($domains))
            : \rex_i18n::rawMsg('upkeep_maint_domains_scope_some', (string) count($locked), (string) count($domains));
    }

    /** Schließbarer Hinweisbalken im Backend (Schließen merkt sich die Sitzung des Browsers, assets/js/backend-notice.js) */
    public static function backendNotice(array $notice): string
    {
        $icon = 'active' === $notice['type'] ? 'fa-lock' : 'fa-clock-o';
        return '<div class="alert alert-danger upk-backend-notice" role="status" data-upk-notice="' . rex_escape($notice['key']) . '">'
            . '<button type="button" class="close" data-upk-notice-close aria-label="' . rex_escape(\rex_i18n::rawMsg('upkeep_backend_notice_close')) . '"><span aria-hidden="true">&times;</span></button>'
            . '<i class="rex-icon fa ' . $icon . '" aria-hidden="true"></i> ' . rex_escape($notice['text']) . '</div>';
    }

    /**
     * Umgehungs-Links je Domain mit Kopier-Knopf.
     *
     * @param array<string, string> $links Domain-Name => Link
     */
    public static function bypassLinkList(array $links): string
    {
        $html = '<div class="upk-link-list">';
        foreach ($links as $name => $url) {
            $html .= '<div class="upk-link-item"><span class="upk-link-name">' . rex_escape($name) . '</span>'
                . '<input class="form-control upk-mono" type="text" readonly value="' . rex_escape($url) . '" aria-label="' . rex_escape($name) . '">'
                . '<clipboard-copy value="' . rex_escape($url) . '" class="btn btn-default btn-xs"><i class="rex-icon fa fa-clone" aria-hidden="true"></i> '
                . rex_escape(\rex_i18n::rawMsg('upkeep_copy')) . '</clipboard-copy></div>';
        }
        return $html . '</div>';
    }
}
