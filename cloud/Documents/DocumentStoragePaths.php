<?php

declare(strict_types=1);

namespace SentryIQCloud\Documents;

use RuntimeException;

final class DocumentStoragePaths
{
    public static function filesDirectory(string $dataDir, bool $create = false): string
    {
        if ($dataDir === '' || !str_starts_with($dataDir, '/') || is_link($dataDir)) {
            throw new RuntimeException('Private document runtime path is invalid.');
        }
        $realDataDir = realpath($dataDir);
        if ($realDataDir === false || !is_dir($dataDir) || rtrim($realDataDir, '/') !== rtrim($dataDir, '/')) {
            throw new RuntimeException('Private document runtime path is not canonical.');
        }
        $documentRootValue = trim((string)($_SERVER['DOCUMENT_ROOT'] ?? ''));
        $documentRoot = $documentRootValue !== '' ? realpath($documentRootValue) : false;
        if ($documentRootValue !== '' && ($documentRoot === false || !is_dir($documentRoot))) {
            throw new RuntimeException('Public web root cannot be resolved safely.');
        }
        if (is_string($documentRoot) && $documentRoot !== ''
            && ($realDataDir === $documentRoot
                || str_starts_with($realDataDir . DIRECTORY_SEPARATOR, rtrim($documentRoot, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR))) {
            throw new RuntimeException('Document data must remain outside the public web root.');
        }

        $documentsDir = $dataDir . '/documents';
        if (!is_dir($documentsDir)) {
            if (!$create || !@mkdir($documentsDir, 0700, true)) {
                if (!is_dir($documentsDir)) throw new RuntimeException('Private document directory is unavailable.');
            }
        }
        $realDocumentsDir = realpath($documentsDir);
        if ($realDocumentsDir === false || is_link($documentsDir)
            || rtrim($realDocumentsDir, '/') !== rtrim($documentsDir, '/')) {
            throw new RuntimeException('Private document directory is not canonical.');
        }
        if (!@chmod($documentsDir, 0700) || (((int)fileperms($documentsDir) & 0077) !== 0)) {
            throw new RuntimeException('Private document directory permissions are unsafe.');
        }

        $filesDir = $documentsDir . '/files';
        if (!is_dir($filesDir)) {
            if (!$create || !@mkdir($filesDir, 0700, true)) {
                if (!is_dir($filesDir)) throw new RuntimeException('Private document files directory is unavailable.');
            }
        }
        $realFilesDir = realpath($filesDir);
        if ($realFilesDir === false || is_link($filesDir)
            || rtrim($realFilesDir, '/') !== rtrim($filesDir, '/')) {
            throw new RuntimeException('Private document files directory is not canonical.');
        }
        if (!@chmod($filesDir, 0700) || (((int)fileperms($filesDir) & 0077) !== 0)) {
            throw new RuntimeException('Private document files directory permissions are unsafe.');
        }
        return $filesDir;
    }
}
