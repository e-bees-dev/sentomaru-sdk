<?php

declare(strict_types=1);

namespace Sentomaru\Adapter;

/**
 * Registro mínimo. Nunca recebe Authorization, Cookie, corpo, token de workload nem o sujeito. Para o PSR-3, uma classe de três métodos
 * que repassa a um `Psr\Log\LoggerInterface` basta.
 */
interface Logger
{
    public function info(string $message): void;

    public function warn(string $message): void;

    public function error(string $message): void;
}
