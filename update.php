<?php

/**
 * Update: install.php legt Tabellen und Standarddaten idempotent an und führt die Migration aus 2.x aus.
 */

require __DIR__ . '/install.php';

// Ältere Muster aus 2.2.x verfeinern (unverändert übernommen)
require __DIR__ . '/install/legacy_patterns.php';

// Nächste Anfrage bereinigt sofort (hebt u. a. automatische Sperren von Proxy-/CDN-Adressen auf)
rex_file::delete(rex_path::addonData('upkeep', 'store/ips_last_cleanup'));

// Klassen-Cache leeren, damit neue Klassen auch für Frontend-Anfragen sofort gefunden werden
rex_delete_cache();
