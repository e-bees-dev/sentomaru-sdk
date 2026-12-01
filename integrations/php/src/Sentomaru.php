<?php

declare(strict_types=1);

namespace Sentomaru\Adapter;

/**
 * O adaptador: configuração validada + cliente + decisão + repasse. Este pacote NÃO verifica assinatura: o servidor Sentomaru verifica
 * a prova RFC 9421. Aqui se monta o envelope da requisição do consumidor, chama-se `POST /v1/{org}/{app}/{env}/evaluations` com o token de
 * workload e aplica-se a decisão (falha fechada).
 */
final class Sentomaru
{
    public readonly Pipeline $pipeline;
    public readonly ?Relay $relay;

    private function __construct(public readonly Config $config, public readonly ?SentomaruClient $client)
    {
        $this->pipeline = new Pipeline($config, $client);
        $this->relay = $client !== null ? new Relay($config, $client) : null;
    }

    /**
     * Valida a configuração (lança ConfigException; nada sobe com configuração insegura) e monta o cliente. `$options` aceita as chaves de
     * Config::fromArray e, para testes, `client` (SentomaruClient) e `transport` (Transport).
     *
     * @param array<string, mixed> $options
     * @throws ConfigException
     */
    public static function create(array $options): self
    {
        $config = Config::fromArray($options);
        $client = $options['client'] ?? null;
        if ($client !== null && !$client instanceof SentomaruClient) {
            throw new ConfigException(['client deve implementar Sentomaru\\Adapter\\SentomaruClient.']);
        }
        $client ??= $config->enabled ? new HttpClient($config, $options['transport'] ?? new CurlTransport()) : null;

        return new self($config, $client);
    }

    /** @param Route|array<string, mixed> $route */
    public function decide(RequestView $request, Route|array $route, mixed $principal = null): Decision
    {
        return $this->pipeline->decide($request, $route instanceof Route ? $route : Route::fromArray($route), $principal);
    }

    /**
     * Se o id de operação foi admitido pela primeira vez e a operação terminou em 5xx, libera o id (melhor esforço) para o retry do app
     * não receber 409. Síncrono: acrescenta até `timeoutMs` à resposta de erro.
     */
    public function releaseAfterFailure(Decision $decision, int $responseStatus): void
    {
        $evaluation = $decision->evaluation;
        if ($responseStatus < 500 || $this->client === null || $decision->reason !== 'verified' || $evaluation === null
            || $decision->firstAdmission !== true || $decision->operationId === null || !is_string($evaluation['installationId'] ?? null)) {
            return;
        }
        try {
            $released = $this->client->releaseOperation($evaluation['installationId'], $decision->operationId);
            if (!$released->ok) {
                $this->config->logger->warn('Sentomaru: não liberou o id de operação (' . (string) $released->code . ').');
            }
        } catch (\Throwable $error) {
            $this->config->logger->warn('Sentomaru: a liberação do id de operação falhou: ' . $error::class . '.');
        }
    }
}
