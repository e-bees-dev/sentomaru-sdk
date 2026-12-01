<?php

declare(strict_types=1);

namespace Sentomaru\Adapter;

/** Erro de configuração: o cliente não é construído (equivalente ao ValidateOnStart do adaptador .NET). */
final class ConfigException extends \RuntimeException
{
    /** @param list<string> $errors */
    public function __construct(public readonly array $errors)
    {
        parent::__construct("Sentomaru: configuração inválida:\n- " . implode("\n- ", $errors));
    }
}
