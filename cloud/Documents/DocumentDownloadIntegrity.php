<?php

declare(strict_types=1);

namespace SentryIQCloud\Documents;

final class DocumentDownloadIntegrity
{
    public const MAX_DOCUMENT_BYTES = 104857600;

    public static function validExpectedSize(mixed $size): bool
    {
        return is_int($size) && $size > 0 && $size <= self::MAX_DOCUMENT_BYTES;
    }

    public static function matchesExpectedSize(mixed $size, string $contents): bool
    {
        return self::validExpectedSize($size) && strlen($contents) === $size;
    }
}
