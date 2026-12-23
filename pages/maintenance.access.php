<?php

/**
 * Wartung > Zugang: Wer kommt trotz Wartung auf die Website, und welche Seiten bleiben erreichbar?
 * Admins stellen es hier ein (SettingsSections 'maint_access', gerendert von pages/settings.php),
 * alle anderen sehen eine Übersicht.
 */

use KLXM\Upkeep\Ui;

$addon = rex_addon::get('upkeep');
$user = rex::requireUser();

echo Ui::maintenanceHead('access');

if ($user->isAdmin()) {
    $upkeepEmbedSection = 'maint_access';
    include rex_path::addon('upkeep', 'pages/settings.php');
    return;
}

$yes = Ui::badge(rex_i18n::rawMsg('upkeep_dash_on'), 'ok');
$no = Ui::badge(rex_i18n::rawMsg('upkeep_dash_off'));
$access = [];
$access[] = Ui::row(rex_i18n::rawMsg('upkeep_set_bypass_logged_in'), $addon->getConfig('bypass_logged_in', true) ? $yes : $no);
$ips = array_filter(array_map('trim', preg_split('/[\r\n,]+/', (string) $addon->getConfig('allowed_ips', '')) ?: []));
$access[] = Ui::row(rex_i18n::rawMsg('upkeep_set_allowed_ips'), Ui::badge((string) count($ips), $ips ? 'info' : 'muted'));
$access[] = Ui::row(rex_i18n::rawMsg('upkeep_set_frontend_password'), \KLXM\Upkeep\Upkeep::hasFrontendPassword() ? $yes : $no);
$access[] = Ui::row(rex_i18n::rawMsg('upkeep_set_allow_bypass_param'), $addon->getConfig('allow_bypass_param', false) ? $yes : $no);
echo Ui::group('', $access, rex_i18n::rawMsg('upkeep_maint_access_admin_only'));
