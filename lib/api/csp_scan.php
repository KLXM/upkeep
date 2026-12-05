<?php

/**
 * Scanner der Content Security Policy (nur Admins im Backend, assets/js/csp-scanner.js).
 *
 * POST index.php?rex-api-call=upkeep_csp_scan&func=pages   Ergebnis je Seite speichern (JSON im Body)
 * GET  index.php?rex-api-call=upkeep_csp_scan&func=status  Anzahl gesammelter Meldungen des laufenden Scans
 */
class rex_api_upkeep_csp_scan extends rex_api_function
{
    protected $published = false;

    public function execute(): never
    {
        rex_response::cleanOutputBuffers();
        $user = rex::getUser();
        if (!$user || !$user->isAdmin()) {
            rex_response::setStatus(rex_response::HTTP_FORBIDDEN);
            rex_response::sendJson(['error' => 'forbidden']);
            exit;
        }
        $func = rex_get('func', 'string', 'status');
        if ('pages' === $func && 'POST' === ($_SERVER['REQUEST_METHOD'] ?? '')) {
            if (!rex_csrf_token::factory('upkeep_csp')->isValid()) {
                rex_response::setStatus(rex_response::HTTP_FORBIDDEN);
                rex_response::sendJson(['error' => 'csrf']);
                exit;
            }
            $data = json_decode((string) file_get_contents('php://input', false, null, 0, 2_000_000), true);
            \KLXM\Upkeep\Csp::storeScanPages(is_array($data) ? $data : []);
            rex_response::sendJson(['ok' => true]);
            exit;
        }
        rex_response::sendJson([
            'running' => \KLXM\Upkeep\Csp::scanRunning(),
            'findings' => count(\KLXM\Upkeep\Csp::findings('scan')),
        ]);
        exit;
    }

    protected function requiresCsrfProtection(): bool
    {
        return false; // eigener Token für POST, s. o.
    }
}
