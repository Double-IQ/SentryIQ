<?php

declare(strict_types=1);

require_once __DIR__ . '/../cloud/Documents/DocumentStoragePaths.php';

use SentryIQCloud\Documents\DocumentStoragePaths;

function documentStoragePathsAssert(bool $condition, string $message): void
{
    if (!$condition) throw new RuntimeException($message);
}

function documentStoragePathsReject(callable $operation, string $message): void
{
    try { $operation(); } catch (RuntimeException) { return; }
    throw new RuntimeException($message);
}

$root = sys_get_temp_dir() . '/sentryiq-document-paths-' . bin2hex(random_bytes(8));
$private = $root . '/private';
$public = $root . '/public';
if (!mkdir($private, 0700, true) || !mkdir($public, 0700, true)) throw new RuntimeException('Unable to prepare document storage path fixtures.');
try {
    $_SERVER['DOCUMENT_ROOT'] = $public;
    $files = DocumentStoragePaths::filesDirectory($private, true);
    documentStoragePathsAssert($files === $private . '/documents/files', 'Resolver should return canonical private files directory.');
    documentStoragePathsAssert((((int)fileperms($private . '/documents') & 0077) === 0), 'Documents directory should be owner-only.');
    documentStoragePathsAssert((((int)fileperms($files) & 0077) === 0), 'Files directory should be owner-only.');

    documentStoragePathsReject(fn() => DocumentStoragePaths::filesDirectory($public, true), 'Data directory inside public web root must be rejected.');
    documentStoragePathsReject(fn() => DocumentStoragePaths::filesDirectory($private . '/missing', false), 'Missing storage directories should not be silently created in read-only mode.');

    $linkedDocs = $private . '/linked-documents';
    if (!symlink($public, $linkedDocs)) throw new RuntimeException('Unable to create linked document directory fixture.');
    documentStoragePathsReject(fn() => DocumentStoragePaths::filesDirectory($linkedDocs, true), 'Symlinked runtime directory must be rejected.');

    $linkedFiles = $private . '/documents/linked-files';
    if (!symlink($public, $linkedFiles)) throw new RuntimeException('Unable to create linked files directory fixture.');
    documentStoragePathsReject(fn() => DocumentStoragePaths::filesDirectory($private, true), 'Symlinked files directory must be rejected.');
    echo "Canonical private document storage path tests passed.\n";
} finally {
    unset($_SERVER['DOCUMENT_ROOT']);
    foreach ([$private . '/documents/linked-files', $private . '/linked-documents'] as $link) if (is_link($link)) unlink($link);
    foreach ([$private . '/documents/files', $private . '/documents'] as $directory) if (is_dir($directory) && !is_link($directory)) rmdir($directory);
    rmdir($private);
    rmdir($public);
    rmdir($root);
}
