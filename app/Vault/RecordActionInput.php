<?php

declare(strict_types=1);

namespace SentryIQ\Vault;

final class RecordActionInput
{
    public static function boundedString(array $input, string $key, int $maxBytes): string|false
    {
        $value = $input[$key] ?? null;
        if (!is_string($value) || $maxBytes < 1 || strlen($value) > $maxBytes) return false;
        return $value;
    }
}
