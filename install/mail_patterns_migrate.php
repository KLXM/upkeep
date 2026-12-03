<?php

/**
 * Bringt die Standardmuster des E-Mail-Schutzes auf den Stand von install/mail_default_patterns.php.
 *
 * - Unveränderte Standardmuster aus 3.2.x werden ersetzt (Status bleibt), entfallene gelöscht.
 * - Vom Admin geänderte Muster bleiben unangetastet.
 * - Die Kategorien bogus_code, apt_patterns, zero_day und email_specific wurden nie ausgewertet und entfallen.
 * - Neue Standardmuster werden ergänzt.
 * Läuft einmal (Config mail_patterns_version).
 */

$addon = rex_addon::get('upkeep');
if ((int) $addon->getConfig('mail_patterns_version', 1) >= 2) {
    return;
}

try {
    $table = rex::getTable('upkeep_mail_default_patterns');
    $new = require __DIR__ . '/mail_default_patterns.php';
    $legacy = require __DIR__ . '/mail_default_patterns_legacy.php';
    $now = date('Y-m-d H:i:s');

    // Alt -> neu je Kategorie über die Beschreibung bzw. die Position zuordnen
    $replacement = [];
    foreach ($legacy as $category => $data) {
        $newPatterns = $new[$category]['patterns'] ?? [];
        foreach ($data['patterns'] as $oldPattern => $description) {
            if (isset($newPatterns[$oldPattern])) {
                continue; // unverändert
            }
            $match = array_search($description, $newPatterns, true);
            $replacement[$category][$oldPattern] = false !== $match ? [(string) $match, $description] : null;
        }
    }

    $sql = rex_sql::factory();
    foreach ($sql->getArray('SELECT id, category, pattern FROM ' . $table . ' WHERE is_default = 1') as $row) {
        $category = (string) $row['category'];
        $pattern = (string) $row['pattern'];
        if (!isset($new[$category])) {
            // nie ausgewertete Kategorie
            if (isset($legacy[$category]['patterns'][$pattern])) {
                rex_sql::factory()->setQuery('DELETE FROM ' . $table . ' WHERE id = ?', [(int) $row['id']]);
            }
            continue;
        }
        if (!array_key_exists($pattern, $replacement[$category] ?? [])) {
            continue; // unverändert übernommen oder vom Admin geändert
        }
        $target = $replacement[$category][$pattern];
        if (null === $target) {
            rex_sql::factory()->setQuery('DELETE FROM ' . $table . ' WHERE id = ?', [(int) $row['id']]);
        } else {
            rex_sql::factory()->setQuery('UPDATE ' . $table . ' SET pattern = ?, description = ?, updated_at = ? WHERE id = ?', [$target[0], $target[1], $now, (int) $row['id']]);
        }
    }

    // Fehlende Standardmuster ergänzen
    $existing = [];
    foreach ($sql->getArray('SELECT category, pattern FROM ' . $table) as $row) {
        $existing[$row['category'] . "\0" . $row['pattern']] = true;
    }
    foreach ($new as $category => $data) {
        foreach ($data['patterns'] as $pattern => $description) {
            if (isset($existing[$category . "\0" . $pattern])) {
                continue;
            }
            $insert = rex_sql::factory();
            $insert->setTable($table);
            $insert->setValue('category', $category);
            $insert->setValue('pattern', $pattern);
            $insert->setValue('description', $description);
            $insert->setValue('severity', $data['severity']);
            $insert->setValue('is_regex', 0);
            $insert->setValue('status', 1);
            $insert->setValue('is_default', 1);
            $insert->setValue('created_at', $now);
            $insert->setValue('updated_at', $now);
            $insert->insert();
        }
    }

    $addon->setConfig('mail_patterns_version', 2);
} catch (Throwable $e) {
    rex_logger::logException($e);
}
