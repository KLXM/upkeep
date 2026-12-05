<?php

/**
 * Meldungen von Content-Security-Policy-Verstößen (report-uri der Richtlinie, KLXM\Upkeep\Csp).
 *
 * POST index.php?rex-api-call=upkeep_csp_report[&scope=backend][&scan=<id>]
 * Öffentlich – der Browser sendet ohne Anmeldung. Nur POST mit JSON bis 16 KB, höchstens 20 Meldungen je Aufruf;
 * Speicherung begrenzt und entdoppelt (Csp::storeReport()). Antwort immer 204.
 */
class rex_api_upkeep_csp_report extends rex_api_function
{
    protected $published = true;

    public function execute(): never
    {
        rex_response::cleanOutputBuffers();
        if ('POST' === ($_SERVER['REQUEST_METHOD'] ?? '')) {
            try {
                $data = json_decode((string) file_get_contents('php://input', false, null, 0, 16384), true);
                if (is_array($data)) {
                    // Reporting API: Liste; report-uri: einzelnes Objekt
                    foreach (array_is_list($data) ? array_slice($data, 0, 20) : [$data] as $report) {
                        if (is_array($report)) {
                            \KLXM\Upkeep\Csp::storeReport($report, rex_get('scan', 'string', ''), rex_get('scope', 'string', 'frontend'));
                        }
                    }
                }
            } catch (Throwable $e) {
                rex_logger::logException($e);
            }
        }
        rex_response::setStatus('204 No Content');
        rex_response::setHeader('Cache-Control', 'no-store');
        rex_response::sendContent('', 'text/plain');
        exit;
    }

    protected function requiresCsrfProtection(): bool
    {
        return false;
    }
}
