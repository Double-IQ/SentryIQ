<?php

declare(strict_types=1);

namespace SentryIQCloud\Documents;

use RuntimeException;

final class DocumentStoragePaths
{
    public static function filesDirectory(string $dataDir, bool $create): string
    {
        if ($dataDir === '' || !str_starts_with($dataDir, '/') || is_link($dataDir) || !is_dir($dataDir)) {
            throw new RuntimeException('Document private data directory is invalid.');
        }
        $realData = realpath($dataDir);
        if ($realData === false || rtrim($realData, '/') !== rtrim($dataDir, '/')) {
            throw new RuntimeException('Document private data directory is not canonical.');
        }
        $dataPermissions = @fileperms($realData);
        if (!is_int($dataPermissions) || ($dataPermissions & 0077) !== 0) {
            throw new RuntimeException('Document private data directory must be owner-only.');
        }
        $documentRootValue = trim((string)($_SERVER['DOCUMENT_ROOT'] ?? ''));
        $documentRoot = $documentRootValue !== '' ? realpath($documentRootValue) : false;
        if ($documentRootValue !== '' && ($documentRoot === false || !is_dir($documentRoot))) {
            throw new RuntimeException('Public document root could not be resolved safely.');
        }
        if (is_string($documentRoot) && $documentRoot !== ''
            && ($realData === $documentRoot
                || str_starts_with($realData . DIRECTORY_SEPARATOR, rtrim($documentRoot, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR))) {
            throw new RuntimeException('Document storage must be outside the public web root.');
        }

        $documentsDirectory = $realData . '/documents';
        if ($create && !is_dir($documentsDirectory) && !@mkdir($documentsDirectory, 0700, true) && !is_dir($documentsDirectory)) {
            throw new RuntimeException('Private documents directory could not be created.');
        }
        if (!is_dir($documentsDirectory) || is_link($documentsDirectory)) throw new RuntimeException('Private documents directory is unavailable.');
        $realDocumentsDirectory = realpath($documentsDirectory);
        if ($realDocumentsDirectory === false || rtrim($realDocumentsDirectory, '/') !== rtrim($documentsDirectory, '/')) {
            throw new RuntimeException('Private documents directory is not canonical.');
        }
        if (!@chmod($realDocumentsDirectory, 0700)) throw new RuntimeException('Private documents directory permissions could not be secured.');
        $documentsPermissions = @fileperms($realDocumentsDirectory);
        if (!is_int($documentsPermissions) || ($documentsPermissions & 0077) !== 0) throw new RuntimeException('Private documents directory must be owner-only.');

        $files = $realDocumentsDirectory . '/files';
        if ($create && !is_dir($files) && !@mkdir($files, 0700, true) && !is_dir($files)) {
            throw new RuntimeException('Private document file directory could not be created.');
        }
        if (!is_dir($files) || is_link($files)) throw new RuntimeException('Private document file directory is unavailable.');
        $realFiles = realpath($files);
        if ($realFiles === false || rtrim($realFiles, '/') !== rtrim($files, '/')) {
            throw new RuntimeException('Private document file directory is not canonical.');
        }
        if (!@chmod($realFiles, 0700)) throw new RuntimeException('Private document file directory permissions could not be secured.');
        $permissions = @fileperms($realFiles);
        if (!is_int($permissions) || ($permissions & 0077) !== 0) {
            throw new RuntimeException('Private document file directory must be owner-only.');
        }
        return $realFiles;
    }

    public static function resolveFile(string $filesDirectory, string $filename): string
    {
        if (!preg_match('/^[a-f0-9]{32}\.[a-z0-9]{1,10}$/', $filename)) {
            throw new RuntimeException('Document filename is invalid.');
        }
        if (!is_dir($filesDirectory) || is_link($filesDirectory)) {
            throw new RuntimeException('Private document file directory is unavailable.');
        }
        $realDirectory = realpath($filesDirectory);
        if ($realDirectory === false || rtrim($realDirectory, '/') !== rtrim($filesDirectory, '/')) {
            throw new RuntimeException('Private document file directory is not canonical.');
        }
        $path = $realDirectory . '/' . $filename;
        if (is_link($path)) throw new RuntimeException('Document blob must not be a symbolic link.');
        return $path;
    }
}
