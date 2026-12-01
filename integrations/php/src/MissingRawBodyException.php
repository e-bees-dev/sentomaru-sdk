<?php

declare(strict_types=1);

namespace Sentomaru\Adapter;

/** O integrador não entregou os bytes crus do corpo (erro de integração, nunca da requisição). */
final class MissingRawBodyException extends \RuntimeException
{
    public function __construct()
    {
        parent::__construct('raw request body was not captured');
    }
}
