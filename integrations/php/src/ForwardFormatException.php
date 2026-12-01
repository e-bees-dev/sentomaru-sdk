<?php

declare(strict_types=1);

namespace Sentomaru\Adapter;

/** Não há @target-uri válido para a requisição (400 forward-format). O Sentomaru não é chamado. */
final class ForwardFormatException extends \RuntimeException
{
    public function __construct(string $reason)
    {
        parent::__construct('forward-format: ' . $reason);
    }
}
