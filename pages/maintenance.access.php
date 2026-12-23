<?php

/**
 * Wartung: Wer kommt trotz Wartung auf die Website? (Überblick; eingestellt wird unter Einstellungen > Wartung)
 */

use KLXM\Upkeep\Ui;
use KLXM\Upkeep\Upkeep;

$addon = rex_addon::get('upkeep');
$user = rex::requireUser();

// Wer kommt trotz Wartung auf die Website?
$access = [];
$yes = Ui::badge(rex_i18n::rawMsg('upkeep_dash_on'), 'ok');
$no = Ui::badge(rex_i18n::rawMsg('upkeep_dash_off'));
$access[] = Ui::row(rex_i18n::rawMsg('upkeep_set_bypass_logged_in'), $addon->getConfig('bypass_logged_in', true) ? $yes : $no);
$ips = array_filter(array_map('trim', preg_split('/[\r\n,]+/', (string) $addon->getConfig('allowed_ips', '')) ?: []));
$access[] = Ui::row(rex_i18n::rawMsg('upkeep_set_allowed_ips'), Ui::badge((string) count($ips), $ips ? 'info' : 'muted'), implode(', ', array_slice($ips, 0, 5)));
$hasPassword = '' !== (string) $addon->getConfig('frontend_password_hash', '') || '' !== (string) $addon->getConfig('frontend_password', '');
$access[] = Ui::row(rex_i18n::rawMsg('upkeep_set_frontend_password'), $hasPassword ? $yes : $no);
$access[] = Ui::row(rex_i18n::rawMsg('upkeep_set_allow_bypass_param'), $addon->getConfig('allow_bypass_param', false) ? $yes : $no);

$foot = $user->isAdmin()
    ? '<a class="btn btn-default" href="' . rex_url::backendPage('upkeep/settings', ['section' => 'maintenance']) . '">' . rex_escape(rex_i18n::rawMsg('upkeep_maint_open_settings')) . '</a>'
    : '';

// Umgehungs-Links je Domain (die Freischaltung gilt je Domain); nur Admins sehen den geheimen Wert
$links = $user->isAdmin() ? Upkeep::getBypassUrls() : [];

echo Ui::maintenanceHead('access')
    . Ui::group('', $access)
    . ([] !== $links ? Ui::group(rex_i18n::rawMsg('upkeep_maint_access_links'), [Ui::row(rex_i18n::rawMsg('upkeep_maint_access_links_label'), Ui::bypassLinkList($links), rex_i18n::rawMsg('upkeep_maint_access_links_help'), '', '', true)]) : '')
    . ('' !== $foot ? '<div class="upk-settings-actions">' . $foot . '</div>' : '');
