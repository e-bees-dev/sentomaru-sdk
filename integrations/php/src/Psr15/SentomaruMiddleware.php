<?php

declare(strict_types=1);

namespace Sentomaru\Adapter\Psr15;

use Psr\Http\Message\ResponseFactoryInterface;
use Psr\Http\Message\ResponseInterface;
use Psr\Http\Message\ServerRequestInterface;
use Psr\Http\Message\StreamFactoryInterface;
use Psr\Http\Server\MiddlewareInterface;
use Psr\Http\Server\RequestHandlerInterface;
use Sentomaru\Adapter\Decision;
use Sentomaru\Adapter\Route;
use Sentomaru\Adapter\Sentomaru;

/**
 * Middleware PSR-15 de UMA operação protegida (cobre Slim, Mezzio, Symfony e Laravel via ponte PSR-7). A operação vem da rota, nunca do
 * cabeçalho assinado. Recusa: responde `{code, ...}` com o status da decisão. Prossegue: chama o próximo manipulador com o atributo
 * `sentomaru.decision` (um Decision). Se o id de operação admitido pela primeira vez terminar em 5xx, o id é liberado (melhor esforço).
 *
 * Posição na pilha: DEPOIS da autenticação do consumidor (precisa do principal) e ANTES de qualquer middleware que consuma ou reescreva o
 * corpo da requisição.
 */
final class SentomaruMiddleware implements MiddlewareInterface
{
    public const DECISION_ATTRIBUTE = 'sentomaru.decision';
    public const PRINCIPAL_ATTRIBUTE = 'sentomaru.principal';

    /** @var \Closure(ServerRequestInterface): mixed */
    private readonly \Closure $principal;

    /**
     * @param callable(ServerRequestInterface): mixed|null $principal claims JÁ validadas pela autenticação do consumidor (array, ArrayAccess ou
     *                                                                objeto); padrão: o atributo `sentomaru.principal` da requisição
     */
    public function __construct(
        private readonly Sentomaru $sentomaru,
        private readonly Route $route,
        private readonly ResponseFactoryInterface $responses,
        private readonly ?StreamFactoryInterface $streams = null,
        ?callable $principal = null,
    ) {
        $this->principal = $principal !== null
            ? \Closure::fromCallable($principal)
            : static fn (ServerRequestInterface $r): mixed => $r->getAttribute(self::PRINCIPAL_ATTRIBUTE);
    }

    public function process(ServerRequestInterface $request, RequestHandlerInterface $handler): ResponseInterface
    {
        [$view, $request] = PsrRequests::view($request, $this->sentomaru->config->logger, $this->streams);
        $decision = $this->sentomaru->decide($view, $this->route, ($this->principal)($request));
        if ($decision->refuses()) {
            return PsrRequests::json($this->responses, $decision->statusCode, $decision->error ?? ['code' => 'integrity-error']);
        }
        try {
            $response = $handler->handle($request->withAttribute(self::DECISION_ATTRIBUTE, $decision));
        } catch (\Throwable $error) {
            $this->sentomaru->releaseAfterFailure($decision, 500);
            throw $error;
        }
        $this->sentomaru->releaseAfterFailure($decision, $response->getStatusCode());

        return $response;
    }

    public static function decisionOf(ServerRequestInterface $request): ?Decision
    {
        $decision = $request->getAttribute(self::DECISION_ATTRIBUTE);

        return $decision instanceof Decision ? $decision : null;
    }
}
