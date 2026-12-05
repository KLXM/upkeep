<?php

/**
 * upkeep Guard für Flarum 2.x – liefert die Extender für flarum/extend.php.
 *
 * In flarum/extend.php (übersteht Flarum-Updates, keine Änderung an Flarums eigenen Dateien):
 *
 *     $upkeepGuard = __DIR__ . '/../redaxo/src/addons/upkeep/standalone/flarum/extend.php';
 *
 *     return array_merge(is_file($upkeepGuard) ? require $upkeepGuard : [], [
 *         // … eigene Extender …
 *     ]);
 *
 * Fehlt upkeep oder ist der Guard ausgeschaltet, läuft Flarum unverändert.
 */

require_once __DIR__ . '/../guard.php';
require_once __DIR__ . '/GuardMiddleware.php';

$middleware = KLXM\Upkeep\Flarum\GuardMiddleware::class;
$first = Flarum\Http\Middleware\InjectActorReference::class;

return [
    (new Flarum\Extend\Middleware('forum'))->insertBefore($first, $middleware),
    (new Flarum\Extend\Middleware('api'))->insertBefore($first, $middleware),
    (new Flarum\Extend\Middleware('admin'))->insertBefore($first, $middleware),
];
