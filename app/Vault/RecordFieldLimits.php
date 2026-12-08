<?php

declare(strict_types=1);

function vault_action_record_fields_within_limits(string $label, string $username, string $password, string $url, string $notes, string $category, string $folder): bool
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
