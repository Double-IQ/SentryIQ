<?php

declare(strict_types=1);

namespace SentryIQ\Vault;

final class RecordFieldLimits
{
    public static function valid(array $fields): bool
    {
        $label = $fields['label'] ?? null;
        $username = $fields['username'] ?? null;
        $password = $fields['password'] ?? null;
        $url = $fields['url'] ?? null;
        $notes = $fields['notes'] ?? null;
        $category = $fields['category'] ?? null;
        $folder = $fields['folder'] ?? null;
        if (!is_string($label) || !is_string($username) || !is_string($password)
            || !is_string($url) || !is_string($notes) || !is_string($category) || !is_string($folder)) {
            return false;
        }
        $length = static fn(string $value): int => function_exists('mb_strlen') ? mb_strlen($value, 'UTF-8') : strlen($value);
        return $length($label) <= 200
            && strlen($username) <= 512
            && strlen($password) <= 4096
            && strlen($url) <= 2048
            && $length($notes) <= 10000
            && $length($category) <= 50
            && $length($folder) <= 100;
    }

    public static function validId(string $id): bool
    {
        return preg_match('/^[a-f0-9]{32}$/', $id) === 1;
    }
}
