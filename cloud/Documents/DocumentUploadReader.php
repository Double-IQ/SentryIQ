<?php

declare(strict_types=1);

namespace SentryIQCloud\Documents;

use RuntimeException;

final class DocumentUploadReader
{
    public const MAX_FILE_BYTES = 104857600;

    public static function read(string $path, int $reportedSize): string
    {
        if ($path === '' || !str_starts_with($path, '/') || is_link($path)
            || $reportedSize < 1 || $reportedSize > self::MAX_FILE_BYTES) {
            throw new RuntimeException('Uploaded document is invalid or exceeds its size limit.');
        }
        $handle = @fopen($path, 'rb');
        if ($handle === false) throw new RuntimeException('Uploaded document is unavailable.');
        try {
            $opened = fstat($handle);
            $linked = @lstat($path);
            if (!is_array($opened) || !is_array($linked)
                || (($opened['mode'] & 0170000) !== 0100000)
                || (($linked['mode'] & 0170000) !== 0100000)
                || $opened['dev'] !== $linked['dev'] || $opened['ino'] !== $linked['ino']
                || $opened['size'] !== $reportedSize) {
                throw new RuntimeException('Uploaded document identity or size does not match.');
            }
            $contents = stream_get_contents($handle, self::MAX_FILE_BYTES + 1);
            $after = fstat($handle);
            if (!is_string($contents) || strlen($contents) !== $reportedSize
                || strlen($contents) > self::MAX_FILE_BYTES
                || !is_array($after) || $after['dev'] !== $opened['dev']
                || $after['ino'] !== $opened['ino'] || $after['size'] !== $reportedSize) {
                throw new RuntimeException('Uploaded document changed during bounded read.');
            }
            return $contents;
        } finally {
            fclose($handle);
        }
    }
}
