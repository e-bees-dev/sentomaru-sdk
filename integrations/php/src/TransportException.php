<?php

declare(strict_types=1);

namespace Sentomaru\Adapter;

/** Falha de rede, TLS ou tempo esgotado. A mensagem nunca leva URL, cabeçalho nem corpo. */
final class TransportException extends \RuntimeException
{
}
