<?php

/**
 * Wartung: Zeitplan der Website-Wartung (Beginn und Ende).
 */

use KLXM\Upkeep\Ui;
use KLXM\Upkeep\Upkeep;

$addon = rex_addon::get('upkeep');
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
        $start = $parseTime(rex_post('maintenance_start_at', 'string', ''));
        $end = $parseTime(rex_post('maintenance_end_at', 'string', ''));
        $error = null;
        if (null === $start || null === $end) {
            $error = 'invalid';
        } else {
            // Wartung aus und kein Beginn geplant: ein Ende hat nichts mehr zu beenden
            if (0 === $start && !$addon->getConfig('frontend_active', false)) {
                $end = 0;
            }
            $error = Upkeep::setSchedule($start, $end);
        }
        echo null === $error
            ? rex_view::success(rex_escape(rex_i18n::rawMsg('upkeep_set_saved')))
            : rex_view::warning(rex_escape(rex_i18n::rawMsg('upkeep_maint_schedule_error_' . $error)));
    }
}

$switches = [];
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

echo Ui::maintenanceHead('schedule')
    . '<form method="post" action="' . rex_url::currentBackendPage() . '">' . $csrf->getHiddenField() . '<input type="hidden" name="upk_save" value="1">'
    . Ui::group('', $switches)
    . '<div class="upk-settings-actions"><button type="submit" class="btn btn-save">' . rex_escape(rex_i18n::rawMsg('upkeep_set_save')) . '</button></div></form>';
