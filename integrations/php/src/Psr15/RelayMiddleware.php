<?php

declare(strict_types=1);

namespace Sentomaru\Adapter\Psr15;

use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Message\StreamFactoryInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;
use Sentomaru\Adapter\RelayResponse;
use Sentomaru\Adapter\Sentomaru;

/**
 * Roteador de repasse pronto, montado em `$mount` (padrão `/integrity`): `POST {mount}/challenges`,
 * `POST {mount}/v1/{org}/{app}/{env}/installations` e `POST {mount}/v1/{org}/{app}/{env}/sessions`. O desafio exige sessão autenticada
 * (o principal) e `authorizeCaller`. O que não casa segue para o próximo manipulador. Monte antes de qualquer middleware que consuma o corpo.
 */
final class RelayMiddleware implements MiddlewareInterface
{
    /** @var \Closure(ServerRequestInterface): mixed */
    private readonly \Closure $principal;
    private readonly string $mount;

    public function __construct(
        private readonly Sentomaru $sentomaru,
        private readonly ResponseFactoryInterface $responses,
        private readonly ?StreamFactoryInterface $streams = null,
        string $mount = '/integrity',
        ?callable $principal = null,
    ) {
        $this->mount = rtrim($mount, '/');
        $this->principal = $principal !== null
            ? \Closure::fromCallable($principal)
            : static fn (ServerRequestInterface $r): mixed => $r->getAttribute(SentomaruMiddleware::PRINCIPAL_ATTRIBUTE);
    }

    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        if (strtoupper($request->getMethod()) !== 'POST') {
            return $handler->handle($request);
        }
        $server = $request->getServerParams();
        $target = is_string($server['REQUEST_URI'] ?? null) && $server['REQUEST_URI'] !== '' ? $server['REQUEST_URI'] : $request->getRequestTarget();
        $path = explode('?', $target, 2)[0];
        if (!str_starts_with($path, $this->mount . '/')) {
            return $handler->handle($request);
        }
        $rest = substr($path, strlen($this->mount));
        $env = null;
        $action = null;
        if (preg_match('~^/challenges/?\z~', $rest) === 1) {
            $action = 'challenge';
        } elseif (preg_match('~^/v1/([^/]+)/([^/]+)/([^/]+)/(installations|sessions)/?\z~', $rest, $m) === 1) {
            $env = rawurldecode($m[3]);
            $action = $m[4];
        }
        if ($action === null) {
            return $handler->handle($request);
        }
        if ($this->sentomaru->relay === null) {
            return PsrRequests::json($this->responses, 503, ['code' => 'sentomaru-disabled']);
        }
        [$view, $request] = PsrRequests::view($request, $this->sentomaru->config->logger, $this->streams);
        $relay = $this->sentomaru->relay;
        $result = match ($action) {
            'challenge' => $relay->issueChallenge($view, ($this->principal)($request), $env),
            'installations' => $relay->completeEnrollment($view, $env),
            default => $relay->renewSession($view, $env),
        };

        return $this->respond($result);
    }

    private function respond(RelayResponse $result): ResponseInterface
    {
        return PsrRequests::json($this->responses, $result->status, $result->body, $result->headers);
    }
}
