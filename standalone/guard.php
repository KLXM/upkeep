<?php

/**
 * upkeep Guard – Schutz von upkeep für Software außerhalb von REDAXO im selben Webroot.
 *
 * Einbinden (vor dem eigentlichen Programm, z. B. ganz oben in dessen index.php):
 *
 *     $upkeepGuard = '/pfad/zum/webroot/redaxo/src/addons/upkeep/standalone/guard.php';
 *     if (is_file($upkeepGuard)) {
 *         require_once $upkeepGuard;
 *         \KLXM\Upkeep\Guard::protect();            // gesperrte Besucher: Sperrseite (403)
 *         \KLXM\Upkeep\Guard::useRealRemoteAddr();  // optional: REMOTE_ADDR = echte Besucher-IP hinter CDN/Proxy
 *     }
 *
 * Fehlversuche melden: \KLXM\Upkeep\Guard::fail('software_login_failed', 'Benutzer xy');
 * Ereignisse melden:   \KLXM\Upkeep\Guard::report('software_spam', 'medium', 'Details');
 *
 * Liegt der Data-Ordner von REDAXO nicht unter redaxo/data (z. B. moderne Struktur), vorher
 * define('UPKEEP_GUARD_DIR', '/pfad/zu/data/addons/upkeep/guard'); setzen.
 * Der Guard bootet REDAXO nicht und greift nicht auf die Datenbank zu. Ist er in upkeep ausgeschaltet
 * oder fehlt das Abbild, tut er nichts.
 */

if (!class_exists(KLXM\Upkeep\ClientIp::class, false)) {
    require __DIR__ . '/../lib/ClientIp.php';
}
if (!class_exists(KLXM\Upkeep\Guard::class, false)) {
    require __DIR__ . '/../lib/Guard.php';
}
