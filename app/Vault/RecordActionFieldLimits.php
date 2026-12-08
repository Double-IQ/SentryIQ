<?php

declare(strict_types=1);

namespace SentryIQ\Vault;

final class RecordActionFieldLimits
{
    public static function validEntryId(string $entryId): bool
    {
        return preg_match('/^[a-f0-9]{32}$/', $entryId) === 1;
    }

    public static function valid(string $label, string $username, string $password, string $url, string $notes, string $category, string $folder): bool
    {
        $length = static fn(string $value): int => function_exists('mb_strlen') ? mb_strlen($value, 'UTF-8') : strlen($value);

        return $length($label) <= 200
            && $length($username) <= 512
            && strlen($password) <= 4096
            && strlen($url) <= 2048
            && $length($notes) <= 10000
            && $length($category) <= 50
            && $length($folder) <= 100;
    }
}
