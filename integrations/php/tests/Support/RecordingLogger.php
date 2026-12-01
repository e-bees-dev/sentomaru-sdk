<?php

declare(strict_types=1);

namespace Sentomaru\Adapter\Tests\Support;

use Sentomaru\Adapter\Logger;

/** Guarda tudo: os testes afirmam o que foi e o que NUNCA foi registrado. */
final class RecordingLogger implements Logger
{
    /** @var list<string> */
    public array $lines = [];

    public function info(string $message): void
    {
        $this->lines[] = 'info: ' . $message;
    }

    public function warn(string $message): void
    {
        $this->lines[] = 'warn: ' . $message;
    }

    public function error(string $message): void
    {
        $this->lines[] = 'error: ' . $message;
    }

    public function text(): string
    {
        return implode("\n", $this->lines);
    }
}
