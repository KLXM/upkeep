<?php

/**
 * Wartung je Domain (YRewrite): Für welche Domains die Website-Wartung gilt, und was eine Domain
 * abweichend von allen Domains einstellt (Texte, Gestaltung, Antwort an Suchmaschinen, Passwort).
 * Gespeichert in „maintenance_domains“ nach YRewrite-ID (siehe Upkeep::domainSettings()).
 * Standard sind alle Domains; eine Auswahl gibt es erst ab zwei Domains. Ohne Auswahl gelten alle
 * (siehe Upkeep::lockedDomains()) – eine eingeschaltete Wartung sperrt also nie nichts.
 */

use KLXM\Upkeep\Ui;
use KLXM\Upkeep\Upkeep;

$addon = rex_addon::get('upkeep');

if (!rex_addon::get('yrewrite')->isAvailable()) {
    echo rex_view::info(rex_escape(rex_i18n::rawMsg('upkeep_yrewrite_not_available')));
    return;
}

$csrf = rex_csrf_token::factory('upkeep_domains');
$domains = Upkeep::maintenanceDomains();
$domainIds = [];
foreach ($domains as $name) {
    $id = (int) rex_yrewrite::getDomainByName($name)?->getId();
    if ($id > 0) {
        $domainIds[$id] = $name;
    }
}

$head = Ui::maintenanceHead('domains');

if (count($domains) <= 1) {
    echo $head . Ui::group('', ['<div class="upk-empty">' . rex_escape(
        [] === $domains ? rex_i18n::rawMsg('upkeep_domains_none') : rex_i18n::rawMsg('upkeep_maint_domains_single', $domains[0]),
    ) . '</div>']);
    return;
}

$isAdmin = rex::requireUser()->isAdmin();
$languages = [];
foreach ((array) json_decode((string) $addon->getConfig('multilanguage_texts', '[]'), true) as $lang) {
    if (is_array($lang) && isset($lang['language_code']) && '' !== (string) $lang['language_code']) {
        $languages[(string) $lang['language_code']] = $lang;
    }
}
if ([] === $languages) {
    $languages['de'] = ['language_code' => 'de', 'language_name' => 'Deutsch'];
}

if ('post' === rex_request_method() && rex_post('upk_save', 'bool')) {
    if (!$csrf->isValid()) {
        echo rex_view::error(rex_i18n::msg('csrf_token_invalid'));
    } else {
        $selected = 'selected' === rex_post('domain_scope', 'string', 'all');
        $picked = array_values(array_intersect($domains, rex_post('domain_locked', 'array', [])));
        $lockAll = !$selected || [] === $picked || count($picked) === count($domains);
        $before = Upkeep::lockedDomains();
        $addon->setConfig('all_domains_locked', $lockAll ? 1 : 0);
        if ($selected) {
            $addon->setConfig('domain_status', array_merge(array_fill_keys($domains, 0), array_fill_keys($picked, 1)));
        }

        // Abweichende Einstellungen je Domain (nur Admins)
        $errors = [];
        if ($isAdmin) {
            $old = Upkeep::domainSettings();
            $own = rex_post('own', 'array', []);
            $posted = rex_post('dom', 'array', []);
            $settings = [];
            foreach ($domainIds as $id => $name) {
                $blocks = array_values(array_intersect(Upkeep::DOMAIN_BLOCKS, array_keys(array_filter((array) ($own[$id] ?? [])))));
                $values = (array) ($posted[$id] ?? []);
                $entry = ['own' => $blocks];
                if (in_array('texts', $blocks, true)) {
                    foreach (array_keys($languages) as $code) {
                        foreach (['title', 'message'] as $f) {
                            $v = trim((string) ($values['texts'][$code][$f] ?? ''));
                            if ('' !== $v) {
                                $entry['texts'][$code][$f] = $v;
                            }
                        }
                    }
                }
                if (in_array('design', $blocks, true)) {
                    foreach (Upkeep::PAGE_DESIGN_KEYS as $key) {
                        $v = trim((string) ($values['design'][$key] ?? ''));
                        if ('' === $v) {
                            continue;
                        }
                        if (in_array($key, ['page_logo', 'page_bg_image'], true) && null === rex_media::get($v)) {
                            $errors[] = $name . ': ' . rex_i18n::rawMsg('upkeep_set_error_media', rex_i18n::rawMsg('upkeep_set_' . $key));
                            continue;
                        }
                        if (in_array($key, ['page_primary_color', 'page_bg_color'], true)) {
                            if (!preg_match('/^#[0-9a-f]{6}$/i', $v)) {
                                $errors[] = $name . ': ' . rex_i18n::rawMsg('upkeep_set_error_color', rex_i18n::rawMsg('upkeep_set_' . $key));
                                continue;
                            }
                            $v = strtolower($v);
                        }
                        $entry['design'][$key] = $v;
                    }
                }
                if (in_array('http', $blocks, true)) {
                    $code = (int) ($values['http']['http_status_code'] ?? 503);
                    $entry['http'] = [
                        'http_status_code' => in_array($code, [503, 403], true) ? $code : 503,
                        'retry_after' => max(0, min(604800, (int) ($values['http']['retry_after'] ?? 3600))),
                        'silent_mode' => empty($values['http']['silent_mode']) ? 0 : 1,
                    ];
                }
                if (in_array('password', $blocks, true)) {
                    $plain = (string) ($values['password'] ?? '');
                    $hash = (string) ($old[$id]['password_hash'] ?? '');
                    if ('' !== $plain) {
                        if (mb_strlen($plain) < 8) {
                            $errors[] = $name . ': ' . rex_i18n::rawMsg('upkeep_set_error_password_short');
                        } else {
                            $hash = password_hash($plain, PASSWORD_DEFAULT);
                        }
                    }
                    if ('' === $hash) {
                        // Eigenes Passwort ohne Wert: nicht speichern, sonst wäre die Domain ohne Passwort
                        $entry['own'] = array_values(array_diff($entry['own'], ['password']));
                        if ('' === $plain) {
                            $errors[] = $name . ': ' . rex_i18n::rawMsg('upkeep_maint_dom_password_missing');
                        }
                    } else {
                        $entry['password_hash'] = $hash;
                    }
                }
                if ([] !== $entry['own']) {
                    $settings[$id] = $entry;
                }
            }
            $addon->setConfig('maintenance_domains', json_encode((object) $settings, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES));
        }

        if ($before !== Upkeep::lockedDomains()) {
            rex_extension::registerPoint(new rex_extension_point('UPKEEP_MAINTENANCE_CHANGED', ['area' => 'domains', 'source' => 'backend']));
        }
        if ([] !== $errors) {
            echo rex_view::warning(rex_escape(rex_i18n::rawMsg('upkeep_set_saved_with_errors')) . '<br>' . implode('<br>', array_map('rex_escape', $errors)));
        } elseif ($selected && [] === $picked) {
            echo rex_view::warning(rex_escape(rex_i18n::rawMsg('upkeep_maint_domains_none_picked')));
        } else {
            echo rex_view::success(rex_escape(rex_i18n::rawMsg('upkeep_set_saved')));
        }
    }
}

$locked = Upkeep::lockedDomains();
$status = (array) $addon->getConfig('domain_status', []);
$frontendOn = (bool) $addon->getConfig('frontend_active', false);

$radio = static fn (string $value, bool $checked, string $label, string $help) => '<label class="upk-domain-scope-option"><input type="radio" name="domain_scope" value="' . $value . '"'
    . ($checked ? ' checked' : '') . '> <span><strong>' . rex_escape($label) . '</strong><small>' . rex_escape($help) . '</small></span></label>';
$list = '';
foreach ($domains as $name) {
    $checked = null !== $locked ? in_array($name, $locked, true) : !empty($status[$name]);
    $list .= '<label><input type="checkbox" name="domain_locked[]" value="' . rex_escape($name) . '"' . ($checked ? ' checked' : '') . '> ' . rex_escape($name) . '</label>';
}

// ---------- Karten je Domain ----------
$settings = Upkeep::domainSettings();
$shared = static fn (string $key) => (string) $addon->getConfig($key, '');
$media = static fn (int $widgetId, string $name, string $value) => rex_var_media::getWidget($widgetId, $name, $value, ['types' => 'jpg,jpeg,png,gif,svg,webp,avif']);
$sharedHint = static fn (string $value) => '' !== $value ? rex_i18n::rawMsg('upkeep_maint_design_shared', $value) : rex_i18n::rawMsg('upkeep_maint_dom_shared_none');
$cards = '';
foreach ($domainIds as $id => $name) {
    $entry = $settings[$id] ?? ['own' => []];
    $ownBlocks = $entry['own'];
    $field = static fn (string ...$path) => 'dom[' . $id . '][' . implode('][', $path) . ']';
    $fid = static fn (string ...$path) => 'upk-d' . $id . '-' . implode('-', $path);
    $isLocked = null === $locked || in_array($name, $locked, true);

    $block = static function (string $key, string $bodyHtml) use ($id, $ownBlocks): string {
        $on = in_array($key, $ownBlocks, true);
        $switchId = 'upk-own-' . $id . '-' . $key;
        return '<div class="upk-dblock">'
            . '<div class="upk-row upk-dblock-head"><div class="upk-row-label"><label for="' . $switchId . '">' . rex_escape(rex_i18n::rawMsg('upkeep_maint_dom_block_' . $key)) . '</label>'
            . '<small class="upk-dblock-off">' . rex_escape(rex_i18n::rawMsg('upkeep_maint_dom_inherit_' . $key)) . '</small>'
            . '<small class="upk-dblock-on">' . rex_escape(rex_i18n::rawMsg('upkeep_maint_dom_own_help_' . $key)) . '</small></div>'
            . '<div class="upk-row-control"><span class="upk-dblock-label">' . rex_escape(rex_i18n::rawMsg('upkeep_maint_dom_own')) . '</span>' . Ui::switch('own[' . $id . '][' . $key . ']', $on, $switchId) . '</div></div>'
            . '<div class="upk-dblock-body">' . $bodyHtml . '</div></div>';
    };

    // Texte je Sprache
    $texts = '';
    foreach ($languages as $code => $lang) {
        $own = (array) ($entry['texts'][$code] ?? []);
        $langName = (string) (($lang['language_name'] ?? '') ?: $code);
        $texts .= Ui::row(rex_i18n::rawMsg('upkeep_set_lt_title') . ' (' . $langName . ')', '<input class="form-control" type="text" id="' . $fid('texts', $code, 'title') . '" name="' . $field('texts', $code, 'title') . '" value="' . rex_escape((string) ($own['title'] ?? '')) . '" placeholder="' . rex_escape((string) ($lang['title'] ?? '')) . '">', '', $fid('texts', $code, 'title'), '', true)
            . Ui::row(rex_i18n::rawMsg('upkeep_set_lt_message') . ' (' . $langName . ')', '<textarea class="form-control" rows="3" id="' . $fid('texts', $code, 'message') . '" name="' . $field('texts', $code, 'message') . '" placeholder="' . rex_escape((string) ($lang['message'] ?? '')) . '">' . rex_escape((string) ($own['message'] ?? '')) . '</textarea>', '', $fid('texts', $code, 'message'), '', true);
    }

    // Gestaltung
    $design = (array) ($entry['design'] ?? []);
    $colorInput = static function (string $key) use ($design, $field, $fid, $shared): string {
        $value = (string) ($design[$key] ?? '');
        $placeholder = '' !== $shared($key) ? $shared($key) : ('page_primary_color' === $key ? '#5b98d7' : '#f8f8f8');
        return '<div class="upk-color"><input class="form-control upk-mono" type="text" id="' . $fid('design', $key) . '" name="' . $field('design', $key) . '" value="' . rex_escape($value) . '"'
            . ' placeholder="' . rex_escape($placeholder) . '" pattern="#[0-9a-fA-F]{6}" maxlength="7">'
            . '<span class="upk-color-swatch" aria-hidden="true" style="background:' . rex_escape('' !== $value ? $value : $placeholder) . '"></span></div>';
    };
    $designHtml = Ui::row(rex_i18n::rawMsg('upkeep_set_page_logo'), $media(200 + $id * 2, $field('design', 'page_logo'), (string) ($design['page_logo'] ?? '')), $sharedHint($shared('page_logo')))
        . Ui::row(rex_i18n::rawMsg('upkeep_set_page_primary_color'), $colorInput('page_primary_color'), '', $fid('design', 'page_primary_color'))
        . Ui::row(rex_i18n::rawMsg('upkeep_set_page_bg_color'), $colorInput('page_bg_color'), '', $fid('design', 'page_bg_color'))
        . Ui::row(rex_i18n::rawMsg('upkeep_set_page_bg_image'), $media(201 + $id * 2, $field('design', 'page_bg_image'), (string) ($design['page_bg_image'] ?? '')), $sharedHint($shared('page_bg_image')))
        . Ui::row(rex_i18n::rawMsg('upkeep_set_page_contact'), '<textarea class="form-control upk-mono" rows="2" id="' . $fid('design', 'page_contact') . '" name="' . $field('design', 'page_contact') . '" placeholder="' . rex_escape($shared('page_contact')) . '">' . rex_escape((string) ($design['page_contact'] ?? '')) . '</textarea>', '', $fid('design', 'page_contact'), '', true);

    // Antwort an Suchmaschinen
    $http = (array) ($entry['http'] ?? []);
    $code = (string) ($http['http_status_code'] ?? $addon->getConfig('http_status_code', '503'));
    $options = '';
    foreach (['503' => 'upkeep_http_503', '403' => 'upkeep_http_403'] as $value => $label) {
        $options .= '<option value="' . $value . '"' . ($code === (string) $value ? ' selected' : '') . '>' . rex_escape(rex_i18n::rawMsg($label)) . '</option>';
    }
    $httpHtml = Ui::row(rex_i18n::rawMsg('upkeep_set_http_status_code'), '<select class="form-control" id="' . $fid('http', 'code') . '" name="' . $field('http', 'http_status_code') . '">' . $options . '</select>', '', $fid('http', 'code'))
        . Ui::row(rex_i18n::rawMsg('upkeep_set_retry_after'), '<input class="form-control" type="number" min="0" max="604800" id="' . $fid('http', 'retry') . '" name="' . $field('http', 'retry_after') . '" value="' . (int) ($http['retry_after'] ?? $addon->getConfig('retry_after', 3600)) . '">', '', $fid('http', 'retry'))
        . Ui::row(rex_i18n::rawMsg('upkeep_set_silent_mode'), Ui::switch($field('http', 'silent_mode'), (bool) ($http['silent_mode'] ?? $addon->getConfig('silent_mode', 0)), $fid('http', 'silent')), rex_i18n::rawMsg('upkeep_set_silent_mode_help'), $fid('http', 'silent'));

    // Passwort
    $hasOwnPassword = '' !== (string) ($entry['password_hash'] ?? '');
    $passwordHtml = Ui::row(rex_i18n::rawMsg('upkeep_set_frontend_password'), '<input class="form-control" type="password" autocomplete="new-password" minlength="8" id="' . $fid('password') . '" name="' . $field('password') . '" placeholder="'
        . rex_escape(rex_i18n::rawMsg($hasOwnPassword ? 'upkeep_set_password_keep' : 'upkeep_set_password_none')) . '">', rex_i18n::rawMsg('upkeep_maint_dom_password_help'), $fid('password'));

    $summary = [] === $ownBlocks
        ? rex_i18n::rawMsg('upkeep_maint_dom_all_inherit')
        : rex_i18n::rawMsg('upkeep_maint_dom_own_list', implode(', ', array_map(static fn (string $b) => rex_i18n::rawMsg('upkeep_maint_dom_block_' . $b), $ownBlocks)));
    $cards .= '<details class="upk-domain-card"' . ([] !== $ownBlocks ? ' open' : '') . '><summary>'
        . '<strong>' . rex_escape($name) . '</strong> <small>' . rex_escape(($isLocked ? rex_i18n::rawMsg('upkeep_maint_dom_locked') : rex_i18n::rawMsg('upkeep_maint_dom_open')) . ' · ' . $summary) . '</small></summary>'
        . '<div class="upk-group">' . $block('texts', $texts) . $block('design', $designHtml) . $block('http', $httpHtml) . $block('password', $passwordHtml) . '</div></details>';
}

echo $head
    . '<form method="post" action="' . rex_url::currentBackendPage() . '">' . $csrf->getHiddenField() . '<input type="hidden" name="upk_save" value="1">'
    . '<h3 class="upk-group-title">' . rex_escape(rex_i18n::rawMsg('upkeep_maint_dom_scope_title')) . '</h3>'
    . '<div class="upk-group"><fieldset class="upk-domain-scope"><legend class="sr-only">' . rex_escape(rex_i18n::rawMsg('upkeep_maint_domains')) . '</legend>'
    . $radio('all', null === $locked, rex_i18n::rawMsg('upkeep_maint_domains_all', (string) count($domains)), rex_i18n::rawMsg('upkeep_maint_domains_all_help'))
    . $radio('selected', null !== $locked, rex_i18n::rawMsg('upkeep_maint_domains_selected'), rex_i18n::rawMsg('upkeep_maint_domains_selected_help'))
    . '<div class="upk-domain-list">' . $list . '</div></fieldset></div>'
    . '<p class="upk-group-note">' . rex_escape(rex_i18n::rawMsg($frontendOn ? 'upkeep_maint_domains_note_on' : 'upkeep_maint_domains_note_off')) . '</p>'
    . ($isAdmin && '' !== $cards ? '<h3 class="upk-group-title">' . rex_escape(rex_i18n::rawMsg('upkeep_maint_dom_cards_title')) . '</h3>'
        . '<p class="upk-group-note upk-group-note--top">' . rex_escape(rex_i18n::rawMsg('upkeep_maint_dom_cards_note')) . '</p>' . $cards : '')
    . '<div class="upk-settings-actions"><button type="submit" class="btn btn-save">' . rex_escape(rex_i18n::rawMsg('upkeep_set_save')) . '</button></div></form>';
