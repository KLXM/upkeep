<?php

/**
 * Wartung je Domain (YRewrite): Für welche Domains die Website-Wartung gilt
 * und wie die Wartungsseite je Domain aussieht (Logo, Farben, Hintergrund, Kontakt).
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
        // Gestaltung je Domain (nach YRewrite-ID); leere Felder übernehmen die gemeinsamen Werte
        $designs = [];
        $designErrors = [];
        foreach (rex_post('design', 'array', []) as $id => $values) {
            $domain = $domainIds[(int) $id] ?? null;
            if (null === $domain || !is_array($values)) {
                continue;
            }
            foreach (Upkeep::PAGE_DESIGN_KEYS as $key) {
                $value = trim((string) ($values[$key] ?? ''));
                if ('' === $value) {
                    continue;
                }
                if (in_array($key, ['page_logo', 'page_bg_image'], true) && null === rex_media::get($value)) {
                    $designErrors[] = $domain . ': ' . rex_i18n::rawMsg('upkeep_set_error_media', rex_i18n::rawMsg('upkeep_set_' . $key));
                    continue;
                }
                if (in_array($key, ['page_primary_color', 'page_bg_color'], true)) {
                    if (!preg_match('/^#[0-9a-f]{6}$/i', $value)) {
                        $designErrors[] = $domain . ': ' . rex_i18n::rawMsg('upkeep_set_error_color', rex_i18n::rawMsg('upkeep_set_' . $key));
                        continue;
                    }
                    $value = strtolower($value);
                }
                $designs[(int) $id][$key] = $value;
            }
        }
        $addon->setConfig('domain_design', json_encode((object) $designs, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES));
        if ([] !== $designErrors) {
            echo rex_view::warning(rex_escape(rex_i18n::rawMsg('upkeep_set_saved_with_errors')) . '<br>' . implode('<br>', array_map('rex_escape', $designErrors)));
        }

        if ($before !== Upkeep::lockedDomains()) {
            rex_extension::registerPoint(new rex_extension_point('UPKEEP_MAINTENANCE_CHANGED', ['area' => 'domains', 'source' => 'backend']));
        }
        echo $selected && [] === $picked
            ? rex_view::warning(rex_escape(rex_i18n::rawMsg('upkeep_maint_domains_none_picked')))
            : rex_view::success(rex_escape(rex_i18n::rawMsg('upkeep_set_saved')));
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

// Gestaltung je Domain
$designs = Upkeep::domainDesigns();
$shared = static fn (string $key) => (string) $addon->getConfig($key, '');
$designHtml = '';
foreach ($domainIds as $id => $name) {
    $values = $designs[$id] ?? [];
    $field = static fn (string $key) => 'design[' . $id . '][' . $key . ']';
    $fid = static fn (string $key) => 'upk-d' . $id . '-' . $key;
    $colorInput = static function (string $key) use ($values, $field, $fid, $shared): string {
        $value = $values[$key] ?? '';
        $placeholder = '' !== $shared($key) ? $shared($key) : ('page_primary_color' === $key ? '#5b98d7' : '#f8f8f8');
        return '<div class="upk-color"><input class="form-control upk-mono" type="text" id="' . $fid($key) . '" name="' . $field($key) . '" value="' . rex_escape($value) . '"'
            . ' placeholder="' . rex_escape($placeholder) . '" pattern="#[0-9a-fA-F]{6}" maxlength="7">'
            . '<span class="upk-color-swatch" aria-hidden="true" style="background:' . rex_escape('' !== $value ? $value : $placeholder) . '"></span></div>';
    };
    $rows = [
        Ui::row(rex_i18n::rawMsg('upkeep_set_page_logo'), rex_var_media::getWidget(200 + $id * 2, $field('page_logo'), $values['page_logo'] ?? '', ['types' => 'jpg,jpeg,png,gif,svg,webp,avif']), $shared('page_logo') ? rex_i18n::rawMsg('upkeep_maint_design_shared', $shared('page_logo')) : ''),
        Ui::row(rex_i18n::rawMsg('upkeep_set_page_primary_color'), $colorInput('page_primary_color'), '', $fid('page_primary_color')),
        Ui::row(rex_i18n::rawMsg('upkeep_set_page_bg_color'), $colorInput('page_bg_color'), '', $fid('page_bg_color')),
        Ui::row(rex_i18n::rawMsg('upkeep_set_page_bg_image'), rex_var_media::getWidget(201 + $id * 2, $field('page_bg_image'), $values['page_bg_image'] ?? '', ['types' => 'jpg,jpeg,png,gif,svg,webp,avif']), $shared('page_bg_image') ? rex_i18n::rawMsg('upkeep_maint_design_shared', $shared('page_bg_image')) : ''),
        Ui::row(rex_i18n::rawMsg('upkeep_set_page_contact'), '<textarea class="form-control upk-mono" rows="2" id="' . $fid('page_contact') . '" name="' . $field('page_contact') . '" placeholder="' . rex_escape($shared('page_contact')) . '">' . rex_escape($values['page_contact'] ?? '') . '</textarea>', '', $fid('page_contact'), '', true),
    ];
    $count = count($values);
    $designHtml .= '<details class="upk-domain-design"' . ($count ? ' open' : '') . '><summary><strong>' . rex_escape($name) . '</strong> <small>'
        . rex_escape($count ? rex_i18n::rawMsg('upkeep_maint_design_own', (string) $count) : rex_i18n::rawMsg('upkeep_maint_design_inherit')) . '</small></summary>'
        . '<div class="upk-group">' . implode('', $rows) . '</div></details>';
}

echo $head
    . '<form method="post" action="' . rex_url::currentBackendPage() . '">' . $csrf->getHiddenField() . '<input type="hidden" name="upk_save" value="1">'
    . '<div class="upk-group"><fieldset class="upk-domain-scope"><legend class="sr-only">' . rex_escape(rex_i18n::rawMsg('upkeep_maint_domains')) . '</legend>'
    . $radio('all', null === $locked, rex_i18n::rawMsg('upkeep_maint_domains_all', (string) count($domains)), rex_i18n::rawMsg('upkeep_maint_domains_all_help'))
    . $radio('selected', null !== $locked, rex_i18n::rawMsg('upkeep_maint_domains_selected'), rex_i18n::rawMsg('upkeep_maint_domains_selected_help'))
    . '<div class="upk-domain-list">' . $list . '</div></fieldset></div>'
    . '<p class="upk-group-note">' . rex_escape(rex_i18n::rawMsg($frontendOn ? 'upkeep_maint_domains_note_on' : 'upkeep_maint_domains_note_off')) . '</p>'
    . ('' !== $designHtml ? '<h3 class="upk-group-title">' . rex_escape(rex_i18n::rawMsg('upkeep_maint_design_title')) . '</h3>'
        . '<p class="upk-group-note">' . rex_escape(rex_i18n::rawMsg('upkeep_maint_design_note')) . '</p>' . $designHtml : '')
    . '<div class="upk-settings-actions"><button type="submit" class="btn btn-save">' . rex_escape(rex_i18n::rawMsg('upkeep_set_save')) . '</button></div></form>';
