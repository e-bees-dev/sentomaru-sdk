<?php

declare(strict_types=1);

namespace Sentomaru\Adapter;

/** Acesso a claims de um principal que pode ser array, ArrayAccess ou objeto simples. */
final class Claims
{
    public static function scalar(mixed $principal, string $name): ?string
    {
        $value = null;
        if (is_array($principal)) {
            $value = $principal[$name] ?? null;
        } elseif ($principal instanceof \ArrayAccess) {
            $value = $principal->offsetExists($name) ? $principal->offsetGet($name) : null;
        } elseif (is_object($principal)) {
            $value = $principal->{$name} ?? null;
        }
        if (is_string($value) && $value !== '') {
            return $value;
        }
        if (is_int($value) || is_float($value)) {
            return (string) $value;
        }

        return null;
    }

    /** @param list<string> $names */
    public static function first(mixed $principal, array $names): string
    {
        foreach ($names as $name) {
            $value = self::scalar($principal, $name);
            if ($value !== null) {
                return $value;
            }
        }

        return '';
    }
}
