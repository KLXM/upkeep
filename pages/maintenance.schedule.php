<?php

/**
 * Wartung: Zeitplan für Website und Backend (Beginn und Ende).
 * Das Backend planen nur Admins (wie das Sperren selbst). Eine geplante Backend-Wartung
 * kündigt ein Balken im Backend an (siehe Upkeep::getBackendNotice()).
 */

use KLXM\Upkeep\Ui;
use KLXM\Upkeep\Upkeep;

$addon = rex_addon::get('upkeep');
$user = rex::requireUser();
$csrf = rex_csrf_token::factory('upkeep_maintenance');
$areas = $user->isAdmin() ? ['frontend', 'backend'] : ['frontend'];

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
        $errors = [];
        foreach ($areas as $area) {
            $start = $parseTime(rex_post($area . '_start_at', 'string', ''));
            $end = $parseTime(rex_post($area . '_end_at', 'string', ''));
            if (null === $start || null === $end) {
                $errors[] = 'invalid';
                continue;
            }
            // Wartung aus und kein Beginn geplant: ein Ende hat nichts mehr zu beenden
            if (0 === $start && !$addon->getConfig($area . '_active', false)) {
                $end = 0;
            }
            if (null !== ($error = Upkeep::setSchedule($start, $end, 'backend', $area))) {
                $errors[] = $error;
            }
        }
        echo [] === $errors
            ? rex_view::success(rex_escape(rex_i18n::rawMsg('upkeep_set_saved')))
            : rex_view::warning(rex_escape(implode(' ', array_map(static fn (string $e) => rex_i18n::rawMsg('upkeep_maint_schedule_error_' . $e), array_unique($errors)))));
    }
}

$dtInput = static fn (string $name, int $ts, string $id) => '<input type="datetime-local" class="form-control" id="' . $id . '" name="' . $name . '" value="'
    . ($ts > 0 ? rex_escape(date('Y-m-d\TH:i', $ts)) : '') . '" min="' . rex_escape(date('Y-m-d\TH:i')) . '">';

$groups = '';
foreach ($areas as $area) {
    $schedule = Upkeep::getSchedule($area);
    $rows = [
        Ui::row(rex_i18n::rawMsg('upkeep_maint_start_at'), $dtInput($area . '_start_at', $schedule['start'], 'upk-' . $area . '-start'), rex_i18n::rawMsg('upkeep_maint_' . $area . '_start_help'), 'upk-' . $area . '-start', Ui::icon('fa-clock-o', 'blue')),
        Ui::row(rex_i18n::rawMsg('upkeep_maint_end_at'), $dtInput($area . '_end_at', $schedule['end'], 'upk-' . $area . '-end'), rex_i18n::rawMsg('upkeep_maint_end_at_help'), 'upk-' . $area . '-end', Ui::icon('fa-hourglass-end', 'green')),
    ];
    if ($schedule['start'] > 0 || $schedule['end'] > 0) {
        $plan = $schedule['start'] > 0
            ? rex_i18n::rawMsg('upkeep_maint_schedule_planned', $formatTime($schedule['start']), $schedule['end'] > 0 ? $formatTime($schedule['end']) : rex_i18n::rawMsg('upkeep_maint_schedule_open_end'))
            : rex_i18n::rawMsg('upkeep_maint_schedule_ends', $formatTime($schedule['end']));
        $rows[] = Ui::row(rex_i18n::rawMsg('upkeep_maint_schedule'), Ui::badge($plan, 'info'));
    }
    $groups .= Ui::group(rex_i18n::rawMsg('upkeep_maint_' . $area), $rows, 'backend' === $area ? rex_i18n::rawMsg('upkeep_maint_backend_schedule_note') : '');
}

echo Ui::maintenanceHead('schedule')
    . '<form method="post" action="' . rex_url::currentBackendPage() . '">' . $csrf->getHiddenField() . '<input type="hidden" name="upk_save" value="1">'
    . $groups
    . '<div class="upk-settings-actions"><button type="submit" class="btn btn-save">' . rex_escape(rex_i18n::rawMsg('upkeep_set_save')) . '</button></div></form>';
