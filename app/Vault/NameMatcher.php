<?php

declare(strict_types=1);

namespace SentryIQ\Vault;

final class NameMatcher
{
    public static function key(string $value): string
    {
        if (class_exists(\Normalizer::class)) {
            $normalized = \Normalizer::normalize($value, \Normalizer::FORM_C);
            if (is_string($normalized)) $value = $normalized;
        }
        return function_exists('mb_strtolower') ? mb_strtolower($value, 'UTF-8') : strtolower($value);
    }

    public static function equals(string $left, string $right): bool
    {
        return self::key(trim($left)) === self::key(trim($right));
    }
}
