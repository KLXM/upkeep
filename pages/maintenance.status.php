<?php

/**
 * Wartung: Website (Frontend) und Backend sperren/freigeben, mit Überblick, wer trotzdem Zugang hat.
 */

use KLXM\Upkeep\Ui;
use KLXM\Upkeep\Upkeep;

$addon = rex_addon::get('upkeep');
$user = rex::requireUser();
$csrf = rex_csrf_token::factory('upkeep_maintenance');

// Zeitplan fällig? (Status vor der Anzeige aktualisieren)
Upkeep::applySchedule();

/** datetime-local (Ortszeit) -> Unix-Zeit; 0 = leer, null = ungültig */
$parseTime = static function (string $value): ?int {
    $value = trim($value);
    if ('' === $value) {
        return 0;
    }
    $date = DateTimeImmutable::createFromFormat('!Y-m-d\TH:i', $value) ?: DateTimeImmutable::createFromFormat('!Y-m-d\TH:i:s', $value);
    return $date instanceof DateTimeImmutable ? $date->getTimestamp() : null;
};
$formatTime = static fn (int $ts): string => $ts > 0 ? date('d.m.Y H:i', $ts) : '';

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
            if ((bool) $addon->getConfig($area . '_active', false) === $on) {
                continue;
            }
            if (method_exists(Upkeep::class, 'setMaintenance')) {
                Upkeep::setMaintenance($area, $on, 'backend');
            } else {
                $addon->setConfig($area . '_active', $on ? 1 : 0);
            }
        }

        // Zeitplan (nur Website)
        $start = $parseTime(rex_post('maintenance_start_at', 'string', ''));
        $end = $parseTime(rex_post('maintenance_end_at', 'string', ''));
        $error = null;
        if (null === $start || null === $end) {
            $error = 'invalid';
        } else {
            // Wartung aus und kein Beginn geplant: ein Ende hat nichts mehr zu beenden
            if (0 === $start && !$areas['frontend']) {
                $end = 0;
            }
            $error = Upkeep::setSchedule($start, $end);
        }
        echo null === $error
            ? rex_view::success(rex_escape(rex_i18n::rawMsg('upkeep_set_saved')))
            : rex_view::warning(rex_escape(rex_i18n::rawMsg('upkeep_maint_schedule_error_' . $error)));
    }
}

$frontendOn = (bool) $addon->getConfig('frontend_active', false);
$backendOn = (bool) $addon->getConfig('backend_active', false);

$switches = [
    Ui::row(rex_i18n::rawMsg('upkeep_maint_frontend'), Ui::switch('frontend_active', $frontendOn, 'upk-frontend'), rex_i18n::rawMsg('upkeep_maint_frontend_help'), 'upk-frontend', Ui::icon('fa-globe', 'red')),
];
if ($user->isAdmin()) {
    $switches[] = Ui::row(rex_i18n::rawMsg('upkeep_maint_backend'), Ui::switch('backend_active', $backendOn, 'upk-backend'), rex_i18n::rawMsg('upkeep_maint_backend_help'), 'upk-backend', Ui::icon('fa-users', 'orange'));
}

// Zeitplan
$schedule = Upkeep::getSchedule();
$dtInput = static fn (string $name, int $ts, string $id) => '<input type="datetime-local" class="form-control" id="' . $id . '" name="' . $name . '" value="'
    . ($ts > 0 ? rex_escape(date('Y-m-d\TH:i', $ts)) : '') . '" min="' . rex_escape(date('Y-m-d\TH:i')) . '">';
$switches[] = Ui::row(rex_i18n::rawMsg('upkeep_maint_start_at'), $dtInput('maintenance_start_at', $schedule['start'], 'upk-start-at'), rex_i18n::rawMsg('upkeep_maint_start_at_help'), 'upk-start-at', Ui::icon('fa-clock-o', 'blue'));
$switches[] = Ui::row(rex_i18n::rawMsg('upkeep_maint_end_at'), $dtInput('maintenance_end_at', $schedule['end'], 'upk-end-at'), rex_i18n::rawMsg('upkeep_maint_end_at_help'), 'upk-end-at', Ui::icon('fa-hourglass-end', 'green'));
if ($schedule['start'] > 0 || $schedule['end'] > 0) {
    $plan = $schedule['start'] > 0
        ? rex_i18n::rawMsg('upkeep_maint_schedule_planned', $formatTime($schedule['start']), $schedule['end'] > 0 ? $formatTime($schedule['end']) : rex_i18n::rawMsg('upkeep_maint_schedule_open_end'))
        : rex_i18n::rawMsg('upkeep_maint_schedule_ends', $formatTime($schedule['end']));
    $switches[] = Ui::row(rex_i18n::rawMsg('upkeep_maint_schedule'), Ui::badge($plan, 'info'));
}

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

echo '<form method="post" action="' . rex_url::currentBackendPage() . '">' . $csrf->getHiddenField() . '<input type="hidden" name="upk_save" value="1">'
    . Ui::group(rex_i18n::rawMsg('upkeep_maint_group_switches'), $switches, rex_i18n::rawMsg('upkeep_maint_admin_note'))
    . '<div class="upk-settings-actions"><a class="btn btn-default" href="' . rex_escape(rex_url::frontend()) . '" target="_blank" rel="noopener">' . rex_escape(rex_i18n::rawMsg('upkeep_maint_preview')) . '</a>'
    . '<button type="submit" class="btn btn-save">' . rex_escape(rex_i18n::rawMsg('upkeep_set_save')) . '</button></div></form>'
    . Ui::group(rex_i18n::rawMsg('upkeep_maint_group_access'), $access)
    . ('' !== $foot ? '<div class="upk-settings-actions">' . $foot . '</div>' : '');
