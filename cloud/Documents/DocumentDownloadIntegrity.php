<?php

declare(strict_types=1);

namespace SentryIQCloud\Documents;

final class DocumentDownloadIntegrity
{
    public static function validExpectedSize(mixed $size): bool
    {
        return is_int($size) && $size > 0 && $size <= DocumentUploadLimits::MAX_FILE_BYTES;
    }

    public static function matchesExpectedSize(int $size, string $contents): bool
    {
        return self::validExpectedSize($size) && strlen($contents) === $size;
    }
}
