<?php

declare(strict_types=1);

namespace SentryIQ\Security;

final class FirstRunInput
{
    public static function boundedString(array $post, string $key, int $maxBytes): string|false
    {
        $value = $post[$key] ?? null;
        if (!is_string($value) || $maxBytes < 1 || strlen($value) > $maxBytes) return false;
        return $value;
    }
}
