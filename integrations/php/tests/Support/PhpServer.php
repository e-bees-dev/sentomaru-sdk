<?php

declare(strict_types=1);

namespace Sentomaru\Adapter\Tests\Support;

/** Servidor embutido do PHP (`php -S`) como processo de teste: HTTP real, sem dependência de rede externa. */
final class PhpServer
{
    /** @var resource|null */
    private $process;
    public readonly int $port;
    public readonly string $dir;

    /** @param array<string, string> $env */
    public function __construct(string $router, array $env = [])
    {
        $this->dir = sys_get_temp_dir() . '/sentomaru-php-' . bin2hex(random_bytes(6));
        mkdir($this->dir, 0700, true);
        $probe = stream_socket_server('tcp://127.0.0.1:0');
        $this->port = (int) substr((string) stream_socket_get_name($probe, false), strrpos((string) stream_socket_get_name($probe, false), ':') + 1);
        fclose($probe);
        $command = [PHP_BINARY, '-S', '127.0.0.1:' . $this->port, $router];
        $this->process = proc_open($command, [0 => ['file', '/dev/null', 'r'], 1 => ['file', '/dev/null', 'w'], 2 => ['file', $this->dir . '/server.log', 'w']], $pipes, null, array_merge(getenv(), ['MOCK_DIR' => $this->dir], $env));
        if (!is_resource($this->process)) {
            throw new \RuntimeException('could not start php -S');
        }
        for ($i = 0; $i < 100; ++$i) {
            $socket = @fsockopen('127.0.0.1', $this->port, $errno, $error, 0.1);
            if ($socket !== false) {
                fclose($socket);

                return;
            }
            usleep(50_000);
        }
        throw new \RuntimeException('php -S did not start');
    }

    public function url(): string
    {
        return 'http://127.0.0.1:' . $this->port;
    }

    /** @param array<string, mixed> $scenario */
    public function scenario(array $scenario): void
    {
        file_put_contents($this->dir . '/scenario.json', json_encode($scenario));
        @unlink($this->dir . '/seen.jsonl');
    }

    /** @return list<array<string, mixed>> */
    public function seen(): array
    {
        $file = $this->dir . '/seen.jsonl';
        if (!is_file($file)) {
            return [];
        }

        return array_map(static fn (string $l): array => json_decode($l, true), array_values(array_filter(explode("\n", (string) file_get_contents($file)))));
    }

    public function stop(): void
    {
        if (is_resource($this->process)) {
            proc_terminate($this->process);
            proc_close($this->process);
        }
        $this->process = null;
        foreach (glob($this->dir . '/*') ?: [] as $f) {
            @unlink($f);
        }
        @rmdir($this->dir);
    }
}
