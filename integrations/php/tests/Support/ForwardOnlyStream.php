<?php

declare(strict_types=1);

namespace Sentomaru\Adapter\Tests\Support;

use Psr\Http\Message\StreamInterface;

/** Fluxo PSR-7 que só avança (sem tamanho conhecido, sem rebobinar): um corpo chunked sem Content-Length. */
final class ForwardOnlyStream implements StreamInterface
{
    private int $pos = 0;

    public function __construct(private readonly string $data)
    {
    }

    public function __toString(): string
    {
        return substr($this->data, $this->pos);
    }

    public function close(): void
    {
    }

    public function detach()
    {
        return null;
    }

    public function getSize(): ?int
    {
        return null;
    }

    public function tell(): int
    {
        return $this->pos;
    }

    public function eof(): bool
    {
        return $this->pos >= strlen($this->data);
    }

    public function isSeekable(): bool
    {
        return false;
    }

    public function seek(int $offset, int $whence = SEEK_SET): void
    {
        throw new \RuntimeException('not seekable');
    }

    public function rewind(): void
    {
        throw new \RuntimeException('not seekable');
    }

    public function isWritable(): bool
    {
        return false;
    }

    public function write(string $string): int
    {
        throw new \RuntimeException('read only');
    }

    public function isReadable(): bool
    {
        return true;
    }

    public function read(int $length): string
    {
        $chunk = substr($this->data, $this->pos, $length);
        $this->pos += strlen($chunk);

        return $chunk;
    }

    public function getContents(): string
    {
        return $this->read(strlen($this->data));
    }

    public function getMetadata(?string $key = null)
    {
        return $key === null ? [] : null;
    }
}
