<?php

declare(strict_types=1);

namespace SentryIQCloud\Documents;

use RuntimeException;

final class DocumentFileDeletion
{
    public static function delete(string $path): void
    {
        if ($path === '' || !str_starts_with($path, '/') || is_link($path)) {
            throw new RuntimeException('Encrypted document path is invalid.');
        }
        $directory = dirname($path);
        $realDirectory = realpath($directory);
        if ($realDirectory === false || !is_dir($directory) || is_link($directory)
            || rtrim($realDirectory, '/') !== rtrim($directory, '/')) {
            throw new RuntimeException('Encrypted document directory is not canonical.');
        }
        $entry = @lstat($path);
        if ($entry === false) {
            if (file_exists($path) || is_link($path)) throw new RuntimeException('Encrypted document path cannot be inspected.');
            return;
        }
        if (($entry['mode'] & 0170000) !== 0100000 || (($entry['mode'] & 0077) !== 0)) {
            throw new RuntimeException('Encrypted document is not a private regular file.');
        }
        if (!@unlink($path)) throw new RuntimeException('Encrypted document could not be deleted.');
        if (file_exists($path) || is_link($path)) throw new RuntimeException('Encrypted document deletion could not be verified.');
    }
}
