<?php

declare(strict_types=1);

namespace SentryIQCloud\Documents;

final class DocumentFileDeletion
{
    public static function delete(string $path): bool
    {
        if ($path === '' || !str_starts_with($path, '/') || is_link($path)) {
            return false;
        }
        if (!file_exists($path)) {
            return !is_link($path);
        }
        if (!is_file($path) || !is_writable(dirname($path))) {
            return false;
        }
        if (!@unlink($path)) {
            return false;
        }
        return !file_exists($path) && !is_link($path);
    }
}
