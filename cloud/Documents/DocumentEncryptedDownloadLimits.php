<?php

declare(strict_types=1);

namespace SentryIQCloud\Documents;

final class DocumentEncryptedDownloadLimits
{
    public const MAX_ENVELOPE_BYTES = 140 * 1024 * 1024;

    public static function validSize(int|false $size): bool
    {
        return is_int($size) && $size > 0 && $size <= self::MAX_ENVELOPE_BYTES;
    }

    public static function readBoundedFile(string $path): string|false
    {
        if ($path === '' || !str_starts_with($path, '/') || is_link($path) || !is_file($path)) {
            return false;
        }
        $handle = @fopen($path, 'rb');
        if ($handle === false) return false;
        try {
            $opened = fstat($handle);
            $linked = @lstat($path);
            if (!is_array($opened) || !is_array($linked)
                || (($linked['mode'] & 0170000) !== 0100000)
                || $opened['dev'] !== $linked['dev']
                || $opened['ino'] !== $linked['ino']) {
                return false;
            }
            $size = $opened['size'] ?? false;
            if (!self::validSize($size)) return false;
            $contents = stream_get_contents($handle, self::MAX_ENVELOPE_BYTES + 1);
            return is_string($contents)
                && strlen($contents) === $size
                && strlen($contents) <= self::MAX_ENVELOPE_BYTES
                ? $contents
                : false;
        } finally {
            fclose($handle);
        }
    }
}
