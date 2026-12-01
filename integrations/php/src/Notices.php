<?php

declare(strict_types=1);

namespace Sentomaru\Adapter;

/** Avisos de processo: o default de política uma vez; a falta de chamador no máximo uma vez por minuto. */
final class Notices
{
    private bool $defaultPolicyWarned = false;
    private ?float $missingCallerAt = null;

    public function firstDefaultPolicy(): bool
    {
        if ($this->defaultPolicyWarned) {
            return false;
        }
        $this->defaultPolicyWarned = true;

        return true;
    }

    public function missingCallerLogDue(?float $now = null): bool
    {
        $now ??= microtime(true);
        if ($this->missingCallerAt !== null && $now - $this->missingCallerAt < 60.0) {
            return false;
        }
        $this->missingCallerAt = $now;

        return true;
    }
}
