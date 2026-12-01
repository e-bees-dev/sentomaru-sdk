<?php

declare(strict_types=1);

namespace Sentomaru\Adapter;

/** Padrão: avisos e erros vão ao `error_log` do PHP; informação é descartada. */
final class ErrorLogLogger implements Logger
{
    public function info(string $message): void
    {
    }

    public function warn(string $message): void
    {
        error_log('[sentomaru] warn: ' . $message);
    }

    public function error(string $message): void
    {
        error_log('[sentomaru] error: ' . $message);
    }
}
