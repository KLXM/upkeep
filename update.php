<?php

/**
 * Update: install.php legt Tabellen und Standarddaten idempotent an und führt die Migration aus 2.x aus.
 */

require __DIR__ . '/install.php';

// Ältere Muster aus 2.2.x verfeinern (unverändert übernommen)
require __DIR__ . '/install/legacy_patterns.php';

// Nächste Anfrage bereinigt sofort (hebt u. a. automatische Sperren von Proxy-/CDN-Adressen auf)
rex_file::delete(rex_path::addonData('upkeep', 'store/ips_last_cleanup'));

// Bis 3.8.0-beta2 sperrte die Website-Wartung mit YRewrite nichts, solange weder „Alle Domains sperren“ noch eine
// einzelne Domain gewählt war. Seitdem gilt sie dann für alle Domains. Damit das Update keine Website unerwartet
// sperrt, wird eine solche wirkungslose Wartung ausgeschaltet und ein geplanter Beginn verworfen. Gesperrte Domains,
// „Alle Domains sperren“ und Installationen ohne YRewrite bleiben unverändert.
(static function (): void {
    $addon = rex_addon::get('upkeep');
    // Nur beim Update von einer älteren Version (in update.php liefert getVersion() noch die installierte Version)
    if (rex_version::compare((string) $addon->getVersion(), '3.8.0-beta3', '>=')) {
        return;
    }
    $active = (bool) $addon->getConfig('frontend_active', false);
    $planned = (int) $addon->getConfig('maintenance_start_at', 0) > time();
    if ((!$active && !$planned) || $addon->getConfig('all_domains_locked', false) || !rex_addon::get('yrewrite')->isAvailable()) {
        return;
    }
    // Direkt aus der Tabelle: in der Konsole hat YRewrite seine Domains beim Update noch nicht geladen
    // (Name wie in rex_yrewrite::generatePathFile(): Host plus Port)
    $names = [];
    foreach (rex_sql::factory()->getArray('SELECT domain FROM ' . rex::getTable('yrewrite_domain')) as $row) {
        $url = (string) $row['domain'];
        $parts = parse_url(str_contains($url, '//') ? $url : '//' . $url);
        if (isset($parts['host'])) {
            $names[] = $parts['host'] . (isset($parts['port']) ? ':' . $parts['port'] : '');
        }
    }
    $status = (array) $addon->getConfig('domain_status', []);
    if ([] === $names || [] !== array_filter($names, static fn (string $name): bool => !empty($status[$name]))) {
        return;
    }
    if ($active) {
        $addon->setConfig('frontend_active', 0);
        $addon->setConfig('maintenance_end_at', 0);
        rex_logger::factory()->info('upkeep: Website-Wartung ausgeschaltet – sie war an, galt aber für keine Domain und hat nichts gesperrt.');
    }
    if ($planned) {
        $addon->setConfig('maintenance_start_at', 0);
        $addon->setConfig('maintenance_end_at', 0);
        rex_logger::factory()->info('upkeep: Geplante Website-Wartung verworfen – sie galt für keine Domain und hätte nichts gesperrt.');
    }
})();

// Klassen-Cache leeren, damit neue Klassen auch für Frontend-Anfragen sofort gefunden werden
rex_delete_cache();
