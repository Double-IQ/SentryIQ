<?php

declare(strict_types=1);

namespace SentryIQCloud\Documents;

use RuntimeException;

require_once __DIR__ . '/DocumentEncryptedDownloadLimits.php';

final class DocumentEncryptedDownloadReader
{
    public static function read(string $path): string
    {
        if ($path === '' || !str_starts_with($path, '/') || is_link($path)) {
            throw new RuntimeException('Encrypted document path is invalid.');
        }
        $handle = @fopen($path, 'rb');
        if ($handle === false) throw new RuntimeException('Encrypted document is unavailable.');
        try {
            $opened = fstat($handle);
            $linked = @lstat($path);
            if (!is_array($opened) || !is_array($linked)
                || (($opened['mode'] & 0170000) !== 0100000)
                || (($linked['mode'] & 0170000) !== 0100000)
                || $opened['dev'] !== $linked['dev'] || $opened['ino'] !== $linked['ino']
                || (($opened['mode'] & 0077) !== 0) || (($linked['mode'] & 0077) !== 0)
                || !DocumentEncryptedDownloadLimits::validSize($opened['size'] ?? false)) {
                throw new RuntimeException('Encrypted document type, permissions, or size are invalid.');
            }
            $contents = stream_get_contents($handle, DocumentEncryptedDownloadLimits::MAX_ENVELOPE_BYTES + 1);
            if (!is_string($contents) || strlen($contents) !== $opened['size']
                || !DocumentEncryptedDownloadLimits::validSize(strlen($contents))) {
                throw new RuntimeException('Encrypted document read failed integrity checks.');
            }
            return $contents;
        } finally {
            fclose($handle);
        }
    }
}
