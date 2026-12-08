<?php

declare(strict_types=1);

namespace SentryIQCloud\Documents;

use RuntimeException;

final class DocumentStoragePaths
{
    public static function filesDirectory(string $dataDir, bool $create = false): string
    {
        if ($dataDir === '' || !str_starts_with($dataDir, '/') || is_link($dataDir) || !is_dir($dataDir)) {
            throw new RuntimeException('Private document data directory is unavailable.');
        }
        $base = realpath($dataDir);
        if ($base === false || rtrim($base, '/') !== rtrim($dataDir, '/')) {
            throw new RuntimeException('Private document data directory is not canonical.');
        }

        $documents = $base . '/documents';
        $documentRootValue = trim((string)($_SERVER['DOCUMENT_ROOT'] ?? ''));
        $documentRoot = $documentRootValue !== '' ? realpath($documentRootValue) : false;
        if ($documentRootValue !== '' && ($documentRoot === false || !is_dir($documentRoot))) {
            throw new RuntimeException('Public document root could not be resolved.');
        }
        if (is_string($documentRoot) && $documentRoot !== ''
            && ($documents === $documentRoot
                || str_starts_with($documents . DIRECTORY_SEPARATOR, rtrim($documentRoot, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR))) {
            throw new RuntimeException('Private documents must remain outside the public web root.');
        }

        self::ensureDirectory($documents, $create);
        $files = $documents . '/files';
        self::ensureDirectory($files, $create);
        return $files;
    }

    private static function ensureDirectory(string $path, bool $create): void
    {
        if (is_link($path)) throw new RuntimeException('Private document directory must not be a symbolic link.');
        if (!is_dir($path)) {
            if (!$create || (!mkdir($path, 0700) && !is_dir($path))) {
                throw new RuntimeException('Private document directory is unavailable.');
            }
        }
        $real = realpath($path);
        if ($real === false || $real !== $path || is_link($path)) {
            throw new RuntimeException('Private document directory path is not canonical.');
        }
        if (!@chmod($path, 0700)) {
            $permissions = @fileperms($path);
            if (!is_int($permissions) || (($permissions & 0077) !== 0)) {
                throw new RuntimeException('Private document directory permissions must be owner-only.');
            }
        }
        $permissions = @fileperms($path);
        if (!is_int($permissions) || (($permissions & 0077) !== 0)) {
            throw new RuntimeException('Private document directory permissions must be owner-only.');
        }
    }
}
