<?php

/**
 * Wartung: Website (Frontend) und Backend sperren/freigeben.
 * Domains, Zeitplan und Zugang haben eigene Abschnitte in der Seitenleiste (Ui::maintenanceLayout()).
 */

use KLXM\Upkeep\Ui;
use KLXM\Upkeep\Upkeep;

$addon = rex_addon::get('upkeep');
$user = rex::requireUser();
$csrf = rex_csrf_token::factory('upkeep_maintenance');

// Vorschau der Wartungsseite (neues Fenster)
if (rex_get('preview', 'bool')) {
    Upkeep::previewMaintenancePage();
}

// Zeitplan fällig? (Status vor der Anzeige aktualisieren)
Upkeep::applySchedule();

if ('post' === rex_request_method() && rex_post('upk_save', 'bool')) {
    if (!$csrf->isValid()) {
        echo rex_view::error(rex_i18n::msg('csrf_token_invalid'));
    } else {
        $areas = ['frontend' => rex_post('frontend_active', 'int', 0) ? true : false];
        // Backend sperren dürfen nur Admins (sie selbst bleiben immer drin)
        if ($user->isAdmin()) {
            $areas['backend'] = rex_post('backend_active', 'int', 0) ? true : false;
        }
        foreach ($areas as $area => $on) {
            Upkeep::setMaintenance($area, $on, 'backend');
        }
        echo rex_view::success(rex_escape(rex_i18n::rawMsg('upkeep_set_saved')));
    }
}

$frontendOn = (bool) $addon->getConfig('frontend_active', false);
$backendOn = (bool) $addon->getConfig('backend_active', false);

// Bei mehreren Domains steht direkt am Schalter, wofür er gilt
$frontendHelp = rex_i18n::rawMsg('upkeep_maint_frontend_help');
if (count(Upkeep::maintenanceDomains()) > 1) {
    $frontendHelp .= ' ' . rex_i18n::rawMsg('upkeep_maint_frontend_scope', Ui::domainScopeText());
}

$switches = [
    Ui::row(rex_i18n::rawMsg('upkeep_maint_frontend'), Ui::switch('frontend_active', $frontendOn, 'upk-frontend'), $frontendHelp, 'upk-frontend', Ui::icon('fa-globe', 'red')),
];
if ($user->isAdmin()) {
    $switches[] = Ui::row(rex_i18n::rawMsg('upkeep_maint_backend'), Ui::switch('backend_active', $backendOn, 'upk-backend'), rex_i18n::rawMsg('upkeep_maint_backend_help'), 'upk-backend', Ui::icon('fa-users', 'orange'));
}

echo Ui::maintenanceHead('status')
    . '<form method="post" action="' . rex_url::currentBackendPage() . '">' . $csrf->getHiddenField() . '<input type="hidden" name="upk_save" value="1">'
    . Ui::group('', $switches, rex_i18n::rawMsg('upkeep_maint_admin_note'))
    . '<div class="upk-settings-actions"><a class="btn btn-default" href="' . rex_url::backendPage('upkeep/maintenance/status', ['preview' => 1]) . '" target="_blank" rel="noopener"><i class="rex-icon fa fa-eye" aria-hidden="true"></i> ' . rex_escape(rex_i18n::rawMsg('upkeep_maint_preview_page')) . '</a>'
    . '<a class="btn btn-default" href="' . rex_escape(rex_url::frontend()) . '" target="_blank" rel="noopener">' . rex_escape(rex_i18n::rawMsg('upkeep_maint_preview')) . '</a>'
    . '<button type="submit" class="btn btn-save">' . rex_escape(rex_i18n::rawMsg('upkeep_set_save')) . '</button></div></form>';
