<?php

declare(strict_types=1);

namespace Sentomaru\Adapter;

/** Utilidades de texto: vazio/aparado com espaços Unicode. */
final class Text
{
    /** Vazio ou só espaço (inclui espaços Unicode). Não string conta como vazio. */
    public static function blank(mixed $value): bool
    {
        if ($value === null) {
            return true;
        }
        if (!is_string($value)) {
            return false;
        }
        $trimmed = preg_replace('/^[\p{Z}\s\x{FEFF}]+|[\p{Z}\s\x{FEFF}]+\z/u', '', $value);

        return $trimmed === null ? true : $trimmed === '';
    }

    /** Verdadeiro para texto não vazio depois de aparar. */
    public static function isText(mixed $value): bool
    {
        return is_string($value) && !self::blank($value);
    }
}
