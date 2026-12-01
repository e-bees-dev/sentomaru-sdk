<?php

declare(strict_types=1);

namespace Sentomaru\Adapter;

/** Transporte HTTP mínimo. Lança TransportException em qualquer falha de rede ou de TLS; nunca segue redirecionamentos. */
interface Transport
{
    /**
     * @param array<string, string> $headers
     * @throws TransportException
     */
    public function send(string $method, string $url, array $headers, ?string $body, int $timeoutMs, int $maxResponseBytes): TransportResponse;
}
