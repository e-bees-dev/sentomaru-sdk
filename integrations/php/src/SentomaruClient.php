<?php

declare(strict_types=1);

namespace Sentomaru\Adapter;

/** Contrato do cliente do serviço privado. `HttpClient` é a implementação real; os testes injetam um falso. */
interface SentomaruClient
{
    /** @param array<string, mixed> $request {operation, request, context, externalTokenBindingHash?} */
    public function evaluate(array $request): ClientResult;

    /** @param array<string, mixed> $request {subject, tenant, publicKeyPem?} */
    public function issueChallenge(array $request): ClientResult;

    /** @param array<string, mixed> $envelope {request: ForwardedMessageDto} */
    public function completeEnrollment(array $envelope): ClientResult;

    /** @param array<string, mixed> $envelope {request: ForwardedMessageDto} */
    public function renewSession(array $envelope): ClientResult;

    public function releaseOperation(string $installationId, string $operationId): ClientResult;
}
