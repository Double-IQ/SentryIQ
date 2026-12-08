<?php

declare(strict_types=1);

namespace SentryIQ\Vault;

final class RecordFieldLimits
{
    public static function boundedString(array $post, string $key, int $maxBytes): string|false
    {
        $value = $post[$key] ?? null;
        if (!is_string($value) || $maxBytes < 1 || strlen($value) > $maxBytes) return false;
        return $value;
    }

    public static function optionalUrlInput(string $value): string|false
    {
        return strlen($value) <= 2048 ? $value : false;
    }

    public static function validId(string $id): bool
    {
        return preg_match('/^[a-f0-9]{32}$/', $id) === 1;
    }

    public static function withinLimits(string $label, string $username, string $password, string $url, string $notes, string $category, string $folder): bool
    {
        $length = static fn(string $value): int => function_exists('mb_strlen') ? mb_strlen($value, 'UTF-8') : strlen($value);
        return $label !== '' && $length($label) <= 200
            && $length($username) <= 512
            && $password !== '' && strlen($password) <= 4096
            && strlen($url) <= 2048
            && $length($notes) <= 10000
            && $length($category) <= 50
            && $length($folder) <= 100;
    }
}
