<?php

namespace KLXM\Upkeep\Flarum;

use KLXM\Upkeep\Guard;
use Laminas\Diactoros\Response\HtmlResponse;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;
use Throwable;

/**
 * Flarum-Middleware des upkeep-Guards (Forum, API, Admin):
 * - gesperrte Besucher bekommen die Sperrseite (403), bevor Flarum Sitzung oder Route lädt,
 * - setzt das Attribut `ipAddress` auf die echte Besucher-IP (Flarum nimmt sonst REMOTE_ADDR, also CDN/Proxy),
 *   damit Beiträge, Zugangs-Token und Flarums eigene Drosselung die richtige Adresse sehen,
 * - meldet abgewiesene Anmeldungen, Registrierungen und Passwort-Anfragen als Fehlversuch (Guard::fail()).
 */
final class GuardMiddleware implements MiddlewareInterface
{
    /** POST-Endpunkte (Pfadende) und Ereignistyp */
    private const ENDPOINTS = [
        'login' => 'flarum_login_failed',
        'token' => 'flarum_login_failed',
        'register' => 'flarum_register_failed',
        'forgot' => 'flarum_reset_failed',
        'reset' => 'flarum_reset_failed',
    ];

    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        try {
            if (Guard::isEnabled()) {
                if (Guard::isBlocked()) {
                    $page = Guard::blockPage();
                    return new HtmlResponse($page['body'], $page['status'], $page['headers']);
                }
                $ip = Guard::clientIp();
                if ('0.0.0.0' !== $ip) {
                    $request = $request->withAttribute('ipAddress', $ip);
                }
            }
        } catch (Throwable) {
            // fail open
        }

        $response = $handler->handle($request);

        try {
            $this->observe($request, $response);
        } catch (Throwable) {
        }

        return $response;
    }

    private function observe(ServerRequestInterface $request, ResponseInterface $response): void
    {
        if ('POST' !== strtoupper($request->getMethod())) {
            return;
        }
        $status = $response->getStatusCode();
        // 401 falsche Zugangsdaten, 403 gesperrter Weg, 422 abgewiesene Eingaben; 429 = Flarums eigene Drosselung
        if (!in_array($status, [401, 403, 422, 429], true)) {
            return;
        }
        if (!preg_match('~/(login|token|register|forgot|reset)/?$~', $request->getUri()->getPath(), $m)) {
            return;
        }
        if (Guard::isEnabled()) {
            Guard::fail(self::ENDPOINTS[$m[1]], 'POST ' . $request->getUri()->getPath() . ' → ' . $status);
        }
    }
}
