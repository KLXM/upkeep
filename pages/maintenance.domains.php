<?php

/**
 * Wartung je Domain (YRewrite): Für welche Domains die Website-Wartung gilt.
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

echo $head
    . '<form method="post" action="' . rex_url::currentBackendPage() . '">' . $csrf->getHiddenField() . '<input type="hidden" name="upk_save" value="1">'
    . '<div class="upk-group"><fieldset class="upk-domain-scope"><legend class="sr-only">' . rex_escape(rex_i18n::rawMsg('upkeep_maint_domains')) . '</legend>'
    . $radio('all', null === $locked, rex_i18n::rawMsg('upkeep_maint_domains_all', (string) count($domains)), rex_i18n::rawMsg('upkeep_maint_domains_all_help'))
    . $radio('selected', null !== $locked, rex_i18n::rawMsg('upkeep_maint_domains_selected'), rex_i18n::rawMsg('upkeep_maint_domains_selected_help'))
    . '<div class="upk-domain-list">' . $list . '</div></fieldset></div>'
    . '<p class="upk-group-note">' . rex_escape(rex_i18n::rawMsg($frontendOn ? 'upkeep_maint_domains_note_on' : 'upkeep_maint_domains_note_off')) . '</p>'
    . '<div class="upk-settings-actions"><button type="submit" class="btn btn-save">' . rex_escape(rex_i18n::rawMsg('upkeep_set_save')) . '</button></div></form>';
