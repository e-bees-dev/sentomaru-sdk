<?php

declare(strict_types=1);

namespace Sentomaru\Adapter\Tests\Support;

use Sentomaru\Adapter\ClientResult;
use Sentomaru\Adapter\SentomaruClient;

/** Cliente falso: devolve a resposta roteirizada (ou lança) e guarda o que recebeu. */
final class FakeClient implements SentomaruClient
{
    /** @var list<array<string, mixed>> */
    public array $evaluations = [];
    /** @var list<array{0: string, 1: string}> */
    public array $released = [];

    /** @param array<string, mixed>|null $script {ok, value} | {ok:false, status, code, attestationReason?} | {throws:true} */
    public function __construct(private readonly ?array $script = null, private readonly ?ClientResult $fixed = null)
    {
    }

    public function evaluate(array $request): ClientResult
    {
        $this->evaluations[] = $request;
        if ($this->fixed !== null) {
            return $this->fixed;
        }
        $s = $this->script ?? throw new \LogicException('must not be called');
        if (!empty($s['throws'])) {
            throw new \RuntimeException('network boom');
        }
        if ($s['ok']) {
            return ClientResult::ok($s['value']);
        }

        return ClientResult::fail((int) $s['status'], (string) $s['code'], $s['attestationReason'] ?? null);
    }

    public function issueChallenge(array $request): ClientResult
    {
        throw new \LogicException('unused');
    }

    public function completeEnrollment(array $envelope): ClientResult
    {
        throw new \LogicException('unused');
    }

    public function renewSession(array $envelope): ClientResult
    {
        throw new \LogicException('unused');
    }

    public function releaseOperation(string $installationId, string $operationId): ClientResult
    {
        $this->released[] = [$installationId, $operationId];

        return ClientResult::ok(true, 204);
    }
}
