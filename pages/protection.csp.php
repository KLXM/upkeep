<?php

/**
 * Schutz > Content Security Policy (nur Admins): Richtlinie für Website und Backend, Scanner, gemeldete Verstöße.
 * Logik: KLXM\Upkeep\Csp, Scanner: assets/js/csp-scanner.js.
 */

use KLXM\Upkeep\Csp;
use KLXM\Upkeep\Ui;

$addon = rex_addon::get('upkeep');
$t = static fn (string $key, string ...$args) => rex_i18n::rawMsg($key, ...$args);
$csrf = rex_csrf_token::factory('upkeep_csp');

$tabs = ['frontend', 'scanner', 'reports', 'backend'];
$tab = rex_request('tab', 'string', 'frontend');
$tab = in_array($tab, $tabs, true) ? $tab : 'frontend';
$url = static fn (string $tab, array $p = []) => rex_url::backendPage('upkeep/protection/csp', ['tab' => $tab] + $p);
$scope = 'backend' === $tab ? 'backend' : 'frontend';
$autostart = false;

// Aktionen
if ('post' === rex_request_method()) {
    if (!$csrf->isValid()) {
        echo rex_view::error($t('csrf_token_invalid'));
    } else {
        $action = rex_post('upk_action', 'string', '');
        switch ($action) {
            case 'save_frontend':
                Csp::setMode('frontend', rex_post('csp_mode', 'string', 'off'));
                $addon->setConfig('csp_inline_styles', rex_post('csp_inline_styles', 'bool', false));
                $addon->setConfig('csp_extra_headers', rex_post('csp_extra_headers', 'bool', false));
                $addon->setConfig('csp_nonce', rex_post('csp_nonce', 'bool', false));
                Csp::setSourcesText('frontend', rex_post('csp_sources', 'string', ''));
                echo rex_view::success($t('upkeep_csp_saved'));
                break;
            case 'save_backend':
                Csp::setMode('backend', rex_post('csp_mode', 'string', 'off'));
                Csp::setSourcesText('backend', rex_post('csp_sources', 'string', ''));
                echo rex_view::success($t('upkeep_csp_saved_backend'));
                break;
            case 'allow':
                $s = rex_post('scope', 'string', 'frontend');
                if (Csp::addSource(rex_post('directive', 'string', ''), rex_post('source', 'string', ''), $s)) {
                    echo rex_view::success($t('upkeep_csp_allowed', rex_post('directive', 'string', '') . ' ' . rex_post('source', 'string', '')));
                }
                break;
            case 'inline_styles':
                $addon->setConfig('csp_inline_styles', true);
                echo rex_view::success($t('upkeep_csp_inline_styles_on'));
                break;
            case 'ignore':
                Csp::ignore(rex_post('key', 'string', ''));
                break;
            case 'clear':
                Csp::clearReports('scan' === rex_post('which', 'string', '') ? 'scan' : 'live');
                echo rex_view::success($t('upkeep_csp_cleared'));
                break;
            case 'scan_start':
                $addon->setConfig('csp_scan_per_section', max(0, min(1000, rex_post('per_section', 'int', 5))));
                $addon->setConfig('csp_scan_max', max(1, min(3000, rex_post('max', 'int', 300))));
                $addon->setConfig('csp_scan_extra', mb_substr(trim(rex_post('extra', 'string', '')), 0, 20000));
                Csp::startScan();
                $autostart = true;
                break;
            case 'scan_stop':
                Csp::stopScan();
                echo rex_view::info($t('upkeep_csp_scan_stopped'));
                break;
        }
    }
}

$modeLabel = static fn (string $mode) => $t('upkeep_csp_mode_' . $mode);
$modeBadge = static fn (string $mode) => Ui::badge($modeLabel($mode), match ($mode) { 'enforce' => 'ok', 'report' => 'info', default => 'muted' });

echo Ui::hero($t('upkeep_csp_title'), $t('upkeep_csp_intro'), Ui::icon('fa-shield', 'blue'),
    '<span class="upk-muted">' . rex_escape($t('upkeep_csp_scope_frontend')) . '</span> ' . $modeBadge(Csp::mode('frontend'))
    . ' <span class="upk-muted">' . rex_escape($t('upkeep_csp_scope_backend')) . '</span> ' . $modeBadge(Csp::mode('backend')));

echo Ui::segmented([
    'frontend' => [$t('upkeep_csp_tab_frontend'), $url('frontend')],
    'scanner' => [$t('upkeep_csp_tab_scanner'), $url('scanner')],
    'reports' => [$t('upkeep_csp_tab_reports'), $url('reports')],
    'backend' => [$t('upkeep_csp_tab_backend'), $url('backend')],
], $tab, $t('upkeep_csp_title'));

/** Tabelle zusammengefasster Verstöße mit Vorschlag und Knöpfen */
$findingsTable = static function (array $findings, string $scope, string $returnTab) use ($t, $url): string {
    if (!$findings) {
        return Ui::emptyState($t('upkeep_csp_no_findings'));
    }
    $btn = static fn (string $action, string $label, array $extra, string $class = 'btn-default btn-xs') => Ui::postButton($action, $label, 'upkeep_csp', $extra, $class, '', '', $url($returnTab));
    $rows = '';
    foreach (array_slice($findings, 0, 150) as $f) {
        $hint = match ($f['kind']) {
            'allow' => $t('upkeep_csp_hint_allow', $f['directive'] . ' ' . $f['suggest']),
            'inline-style' => $t('upkeep_csp_hint_inline_style'),
            'inline' => $t('upkeep_csp_hint_inline'),
            'eval' => $t('upkeep_csp_hint_eval'),
            default => $t('upkeep_csp_hint_other'),
        };
        $detail = '';
        if ('' !== $f['sample']) {
            $detail .= '<br><code>' . rex_escape($f['sample']) . '</code>';
        }
        if ('' !== $f['location']) {
            $detail .= '<br><small class="upk-muted">' . rex_escape($t('upkeep_csp_location')) . ' ' . rex_escape($f['location']) . '</small>';
        }
        $pages = '<ul class="upk-csp-pages">';
        foreach (array_slice($f['pages'], 0, 3) as $p) {
            $pages .= '<li class="upk-mono">' . rex_escape(mb_strimwidth((string) preg_replace('~^https?://[^/]+~', '', $p), 0, 70, '…')) . '</li>';
        }
        $pages .= count($f['pages']) > 3 ? '<li class="upk-muted">+ ' . (count($f['pages']) - 3) . '</li>' : '';
        $pages .= '</ul>';
        $actions = '';
        if ('allow' === $f['kind']) {
            $actions .= $btn('allow', $t('upkeep_csp_btn_allow'), ['scope' => $scope, 'directive' => $f['directive'], 'source' => $f['suggest']], 'btn-primary btn-xs');
        } elseif ('inline-style' === $f['kind']) {
            $actions .= $btn('inline_styles', $t('upkeep_csp_btn_inline_styles'), [], 'btn-primary btn-xs');
        }
        $actions .= $btn('ignore', $t('upkeep_csp_btn_ignore'), ['key' => $f['key']]);
        $rows .= '<tr>'
            . Ui::td($t('upkeep_csp_col_directive'), '<code>' . rex_escape($f['directive']) . '</code>')
            . Ui::td($t('upkeep_csp_col_source'), '<span class="upk-mono">' . rex_escape($f['source']) . '</span>')
            . Ui::td($t('upkeep_csp_col_pages'), (string) count($f['pages']) . ' · ' . $f['count'] . '×' . $pages)
            . Ui::td($t('upkeep_csp_col_hint'), rex_escape($hint) . $detail)
            . Ui::td('', $actions, 'upk-csp-actions')
            . '</tr>';
    }
    return '<div class="upk-table-wrap"><table class="upk-table"><thead><tr><th>' . rex_escape($t('upkeep_csp_col_directive')) . '</th><th>'
        . rex_escape($t('upkeep_csp_col_source')) . '</th><th>' . rex_escape($t('upkeep_csp_col_pages')) . '</th><th>'
        . rex_escape($t('upkeep_csp_col_hint')) . '</th><th></th></tr></thead><tbody>' . $rows . '</tbody></table></div>';
};

/** Richtlinie, Quellen anderer AddOns */
$policyView = static function (string $scope) use ($t): string {
    $by = Csp::allowedByAddons($scope);
    // die Nonce wechselt mit jeder Anfrage: als Platzhalter zeigen
    $policy = str_replace("'nonce-" . rex_response::getNonce() . "'", "'nonce-…'", Csp::policy('', false, false, $scope));
    $html = '<pre class="upk-csp-policy">' . rex_escape(str_replace('; ', ";\n", $policy)) . '</pre>';
    if ($by) {
        $html .= '<p class="upk-muted" style="margin:8px 0 0">' . rex_escape($t('upkeep_csp_by_addons')) . ' ';
        $items = [];
        foreach ($by as $entry => $name) {
            $items[] = '<code>' . rex_escape($entry) . '</code>' . ('' !== $name ? ' (' . rex_escape($name) . ')' : '');
        }
        $html .= implode(', ', $items) . '</p>';
    }
    // 'strict-dynamic': Browser ignorieren dann Hosts und 'self' in script-src – jedes <script> braucht die Nonce
    if (in_array("'strict-dynamic'", Csp::directives($scope)['script-src'] ?? [], true)) {
        $html .= '<p class="upk-muted" style="margin:8px 0 0"><strong>' . rex_escape($t(Csp::nonce() ? 'upkeep_csp_strict_dynamic' : 'upkeep_csp_strict_dynamic_no_nonce')) . '</strong></p>';
    }
    return $html;
};

$modeSelect = static function (string $current) use ($t, $modeLabel): string {
    $html = '<select class="form-control" name="csp_mode" id="upk-csp-mode">';
    foreach (Csp::MODES as $mode) {
        $html .= '<option value="' . $mode . '"' . ($mode === $current ? ' selected' : '') . '>' . rex_escape($modeLabel($mode)) . '</option>';
    }
    return $html . '</select>';
};

// ------------------------------------------------------------------------------------------------
if ('frontend' === $tab) {
    $form = '<form method="post" action="' . $url('frontend') . '">' . $csrf->getHiddenField() . '<input type="hidden" name="upk_action" value="save_frontend">'
        . Ui::group($t('upkeep_csp_group_policy'), [
            Ui::row($t('upkeep_csp_mode'), $modeSelect(Csp::mode('frontend')), $t('upkeep_csp_mode_help'), 'upk-csp-mode'),
            Ui::row($t('upkeep_csp_inline_styles'), Ui::switch('csp_inline_styles', Csp::inlineStyles()), $t('upkeep_csp_inline_styles_help')),
            Ui::row($t('upkeep_csp_nonce'), Ui::switch('csp_nonce', Csp::nonce()), $t('upkeep_csp_nonce_help')),
            Ui::row($t('upkeep_csp_extra_headers'), Ui::switch('csp_extra_headers', Csp::extraHeaders()), $t('upkeep_csp_extra_headers_help')),
            Ui::row($t('upkeep_csp_sources'), '<textarea class="form-control upk-csp-sources" rows="6" name="csp_sources" id="upk-csp-sources" spellcheck="false" placeholder="frame-src https://www.youtube-nocookie.com">' . rex_escape(Csp::sourcesText('frontend')) . '</textarea>', $t('upkeep_csp_sources_help'), 'upk-csp-sources', '', true),
        ])
        . '<p><button class="btn btn-save" type="submit">' . rex_escape($t('upkeep_save')) . '</button></p></form>';
    echo $form;
    echo Ui::group($t('upkeep_csp_group_sent'), ['<div class="upk-row upk-row--stack"><div class="upk-row-control">' . $policyView('frontend') . '</div></div>'],
        $t('upkeep_csp_sent_note'));
}

// ------------------------------------------------------------------------------------------------
if ('scanner' === $tab) {
    $scan = Csp::scanInfo();
    $running = Csp::scanRunning() || $autostart;
    if ($autostart) {
        $base = rtrim(rex::getServer(), '/') . '/';
        $sitemap = rex_addon::get('yrewrite')->isAvailable() || rex_addon::get('url')->isAvailable() ? 'sitemap.xml' : '';
        echo '<div class="upk-group" id="upk-csp-scanner" data-autostart="1"'
            . ' data-api="' . rex_escape(rex_url::backendController(['rex-api-call' => 'upkeep_csp_scan'], false)) . '"'
            . ' data-csrf="' . rex_escape($csrf->getValue()) . '"'
            . ' data-base="' . rex_escape($base) . '" data-sitemap="' . rex_escape($sitemap) . '"'
            . ' data-per-section="' . (int) $addon->getConfig('csp_scan_per_section', 5) . '" data-max="' . (int) $addon->getConfig('csp_scan_max', 300) . '"'
            . ' data-extra="' . rex_escape((string) $addon->getConfig('csp_scan_extra', '')) . '"'
            . ' data-done="' . rex_escape(rex_url::backendPage('upkeep/protection/csp', ['tab' => 'scanner', 'scanned' => 1], false)) . '"'
            . ' data-label-collect="' . rex_escape($t('upkeep_csp_scan_collect')) . '" data-label-wait="' . rex_escape($t('upkeep_csp_scan_wait')) . '"'
            . ' data-label-error="' . rex_escape($t('upkeep_csp_scan_error')) . '">'
            . '<div class="upk-csp-progress"><div class="upk-csp-progress-track"><div class="upk-csp-progress-bar"></div></div>'
            . '<p class="upk-csp-progress-label" role="status" aria-live="polite"></p><ul class="upk-csp-progress-log"></ul></div></div>'
            . '<p class="upk-group-note">' . rex_escape($t('upkeep_csp_scan_keep_open')) . '</p>';
        return;
    }

    // Start
    $startForm = '<form method="post" action="' . $url('scanner') . '">' . $csrf->getHiddenField() . '<input type="hidden" name="upk_action" value="scan_start">'
        . Ui::group($t('upkeep_csp_group_scan'), [
            Ui::row($t('upkeep_csp_scan_per_section'), '<input class="form-control" type="number" min="0" max="1000" name="per_section" id="upk-csp-per" value="' . (int) $addon->getConfig('csp_scan_per_section', 5) . '">', $t('upkeep_csp_scan_per_section_help'), 'upk-csp-per'),
            Ui::row($t('upkeep_csp_scan_max'), '<input class="form-control" type="number" min="1" max="3000" name="max" id="upk-csp-max" value="' . (int) $addon->getConfig('csp_scan_max', 300) . '">', '', 'upk-csp-max'),
            Ui::row($t('upkeep_csp_scan_extra'), '<textarea class="form-control upk-csp-sources" rows="3" name="extra" id="upk-csp-extra" spellcheck="false" placeholder="/kontakt.html">' . rex_escape((string) $addon->getConfig('csp_scan_extra', '')) . '</textarea>', $t('upkeep_csp_scan_extra_help'), 'upk-csp-extra', '', true),
        ], $t('upkeep_csp_scan_note'))
        . '<p><button class="btn btn-primary" type="submit"><i class="rex-icon fa fa-play" aria-hidden="true"></i> ' . rex_escape($t('upkeep_csp_scan_start')) . '</button>'
        . ($running ? ' ' . Ui::badge($t('upkeep_csp_scan_running_until', Ui::date((int) $scan['expires'])), 'info') : '')
        . '</p></form>';
    echo $startForm;

    // Grenzen des Scanners – immer sichtbar
    $limits = '<ul class="upk-csp-limits">';
    foreach (['interaction', 'login', 'external', 'backend', 'domains', 'browser'] as $k) {
        $limits .= '<li>' . rex_escape($t('upkeep_csp_limit_' . $k)) . '</li>';
    }
    $limits .= '</ul>';
    echo Ui::group($t('upkeep_csp_group_limits'), ['<div class="upk-row upk-row--stack"><div class="upk-row-control">' . $limits . '</div></div>']);

    // Ergebnis: Seiten, die Interaktion brauchen oder nicht geprüft werden konnten
    $pages = Csp::scanPages();
    if ($scan && $pages) {
        $counts = array_count_values(array_column($pages, 'state'));
        $summary = [];
        foreach ($counts as $state => $n) {
            $summary[] = Ui::badge($t('upkeep_csp_state_' . str_replace('-', '_', $state)) . ': ' . $n, 'ok' === $state ? 'ok' : ('interact' === $state ? 'warn' : 'muted'));
        }
        echo '<p>' . rex_escape($t('upkeep_csp_scan_from', Ui::date((int) $scan['started']))) . ' ' . implode(' ', $summary) . '</p>';

        $todo = array_values(array_filter($pages, static fn ($p) => 'ok' !== $p['state']));
        if ($todo) {
            $rows = '';
            foreach (array_slice($todo, 0, 200) as $p) {
                $notes = implode(' ', array_map(static fn ($n) => Ui::badge($t('upkeep_csp_note_' . str_replace('-', '_', $n)), 'warn'), $p['notes']));
                $open = Csp::scanRunning() && in_array($p['state'], ['interact', 'login', 'frame-blocked', 'error'], true)
                    ? '<a class="btn btn-default btn-xs" target="_blank" rel="noopener" href="' . rex_escape($p['url']) . '"><i class="rex-icon fa fa-external-link" aria-hidden="true"></i> ' . rex_escape($t('upkeep_csp_btn_open')) . '</a>'
                    : '';
                $rows .= '<tr>'
                    . Ui::td($t('upkeep_csp_col_page'), '<span class="upk-mono">' . rex_escape(mb_strimwidth($p['url'], 0, 90, '…')) . '</span>')
                    . Ui::td($t('upkeep_csp_col_state'), Ui::badge($t('upkeep_csp_state_' . str_replace('-', '_', $p['state'])), 'interact' === $p['state'] ? 'warn' : 'muted') . ($p['status'] && 200 !== $p['status'] ? ' <small>HTTP ' . $p['status'] . '</small>' : ''))
                    . Ui::td($t('upkeep_csp_col_todo'), ('' !== $notes ? $notes . '<br>' : '') . '<small>' . rex_escape($t('upkeep_csp_todo_' . str_replace('-', '_', $p['state']))) . ('' !== $p['detail'] ? ' (' . rex_escape($p['detail']) . ')' : '') . '</small>')
                    . Ui::td('', $open, 'upk-csp-actions')
                    . '</tr>';
            }
            echo Ui::listTitle($t('upkeep_csp_need_you'), count($todo));
            echo '<p class="upk-group-note">' . rex_escape($t(Csp::scanRunning() ? 'upkeep_csp_need_you_help' : 'upkeep_csp_need_you_expired')) . '</p>';
            echo '<div class="upk-table-wrap"><table class="upk-table"><thead><tr><th>' . rex_escape($t('upkeep_csp_col_page')) . '</th><th>'
                . rex_escape($t('upkeep_csp_col_state')) . '</th><th>' . rex_escape($t('upkeep_csp_col_todo')) . '</th><th></th></tr></thead><tbody>' . $rows . '</tbody></table></div>';
        }
    }

    // Verstöße aus dem Scan (auch aus manuell geöffneten Seiten, solange der Scan läuft)
    if ($scan) {
        $findings = Csp::findings('scan');
        echo Ui::listTitle($t('upkeep_csp_scan_findings'), count($findings));
        echo $findingsTable($findings, 'frontend', 'scanner');
        echo '<div class="upk-csp-buttons"><a class="btn btn-default" href="' . $url('scanner') . '"><i class="rex-icon fa fa-refresh" aria-hidden="true"></i> ' . rex_escape($t('upkeep_csp_refresh')) . '</a> '
            . (Csp::scanRunning() ? Ui::postButton('scan_stop', $t('upkeep_csp_scan_stop'), 'upkeep_csp', [], 'btn-default', '', 'fa-stop', $url('scanner')) . ' ' : '')
            . Ui::postButton('clear', $t('upkeep_csp_clear'), 'upkeep_csp', ['which' => 'scan'], 'btn-default', $t('upkeep_csp_clear_confirm'), 'fa-trash', $url('scanner')) . '</div>';
    }
}

// ------------------------------------------------------------------------------------------------
if ('reports' === $tab) {
    $findings = Csp::findings('live', 'frontend');
    echo '<p class="upk-group-note">' . rex_escape($t('off' === Csp::mode('frontend') ? 'upkeep_csp_reports_off' : 'upkeep_csp_reports_help')) . '</p>';
    echo Ui::listTitle($t('upkeep_csp_tab_reports'), count($findings));
    echo $findingsTable($findings, 'frontend', 'reports');
    echo '<div class="upk-csp-buttons">' . Ui::postButton('clear', $t('upkeep_csp_clear'), 'upkeep_csp', ['which' => 'live'], 'btn-default', $t('upkeep_csp_clear_confirm'), 'fa-trash', $url('reports')) . '</div>';
}

// ------------------------------------------------------------------------------------------------
if ('backend' === $tab) {
    echo rex_view::info(rex_escape($t('upkeep_csp_backend_info')));
    echo '<form method="post" action="' . $url('backend') . '">' . $csrf->getHiddenField() . '<input type="hidden" name="upk_action" value="save_backend">'
        . Ui::group($t('upkeep_csp_group_backend'), [
            Ui::row($t('upkeep_csp_mode'), $modeSelect(Csp::mode('backend')), $t('upkeep_csp_backend_mode_help'), 'upk-csp-mode'),
            Ui::row($t('upkeep_csp_sources'), '<textarea class="form-control upk-csp-sources" rows="5" name="csp_sources" id="upk-csp-sources" spellcheck="false" placeholder="script-src https://cdn.example.org">' . rex_escape(Csp::sourcesText('backend')) . '</textarea>', $t('upkeep_csp_backend_sources_help'), 'upk-csp-sources', '', true),
        ])
        . '<p><button class="btn btn-save" type="submit">' . rex_escape($t('upkeep_save')) . '</button></p></form>';
    echo Ui::group($t('upkeep_csp_group_sent'), ['<div class="upk-row upk-row--stack"><div class="upk-row-control">' . $policyView('backend') . '</div></div>']);
    $findings = Csp::findings('live', 'backend');
    echo Ui::listTitle($t('upkeep_csp_backend_reports'), count($findings));
    echo $findingsTable($findings, 'backend', 'backend');
}
