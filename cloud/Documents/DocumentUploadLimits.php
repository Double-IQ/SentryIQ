<?php

declare(strict_types=1);

namespace SentryIQCloud\\Documents;

final class DocumentUploadLimits
{
    public const MAX_FILES = 10;
    public const MAX_FILE_BYTES = 104857600;
    public const MAX_BATCH_BYTES = 209715200;

    public static function validBatch(array $sizes): bool
    {
        if (count($sizes) < 1 || count($sizes) > self::MAX_FILES) return false;
        $total = 0;
        foreach ($sizes as $size) {
            if (!is_int($size) || $size <= 0 || $size > self::MAX_FILE_BYTES) return false;
            if ($total > self::MAX_BATCH_BYTES - $size) return false;
            $total += $size;
        }
        return true;
    }

    public static function matchesActualSize(int $reported, int|false $actual): bool
    {
        return $actual !== false
            && $reported > 0
            && $reported <= self::MAX_FILE_BYTES
            && $actual === $reported;
    }
}
