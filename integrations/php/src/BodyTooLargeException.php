<?php

declare(strict_types=1);

namespace Sentomaru\Adapter;

/** O corpo recebido passa de 64 KiB: não é encaminhado ao Sentomaru (413 body-limit). */
final class BodyTooLargeException extends \RuntimeException
{
    public function __construct()
    {
        parent::__construct('body-limit');
    }
}
