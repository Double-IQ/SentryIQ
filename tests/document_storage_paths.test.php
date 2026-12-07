<?php

declare(strict_types=1);

require_once __DIR__ . '/../cloud/Documents/DocumentStoragePaths.php';

use SentryIQCloud\Documents\DocumentStoragePaths;

function documentPathsCheck(bool $condition, string $message): void
{
    if (!$condition) throw new RuntimeException($message);
}

function documentPathsReject(callable $operation, string $message): void
{
    try { $operation(); } catch (Throwable) { return; }
    throw new RuntimeException($message);
}

$root = sys_get_temp_dir() . '/sentryiq-document-paths-' . bin2hex(random_bytes(8));
$private = $root . '/private';
$public = $root . '/public';
mkdir($private, 0700, true);
mkdir($public, 0700, true);
try {
    $_SERVER['DOCUMENT_ROOT'] = $public;
    $files = DocumentStoragePaths::filesDirectory($private, true);
    documentPathsCheck($files === $private . '/documents/files', 'Private files path should be canonical.');
    documentPathsCheck((fileperms($private . '/documents') & 0077) === 0, 'Documents directory must be owner-only.');
    documentPathsCheck((fileperms($files) & 0077) === 0, 'Document files directory must be owner-only.');
    documentPathsReject(
        fn() => DocumentStoragePaths::filesDirectory($public, true),
        'Document storage inside the public root must be rejected.'
    );

    $outside = $root . '/outside';
    mkdir($outside, 0700);
    if (!symlink($outside, $private . '/linked-documents')) throw new RuntimeException('Unable to create symlink fixture.');
    // The canonical documents directory itself must not be replaceable by a symlink.
    rmdir($private . '/documents/files');
    rmdir($private . '/documents');
    if (!symlink($outside, $private . '/documents')) throw new RuntimeException('Unable to create documents symlink fixture.');
    documentPathsReject(
        fn() => DocumentStoragePaths::filesDirectory($private, true),
        'Symlinked documents directory must be rejected.'
    );

    unlink($private . '/documents');
    mkdir($private . '/documents', 0700);
    if (!symlink($outside, $private . '/documents/files')) throw new RuntimeException('Unable to create files symlink fixture.');
    documentPathsReject(
        fn() => DocumentStoragePaths::filesDirectory($private, true),
        'Symlinked files directory must be rejected.'
    );
    echo "Private document path validation tests passed.\n";
} finally {
    unset($_SERVER['DOCUMENT_ROOT']);
    $it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
    foreach ($it as $item) {
        if ($item->isLink() || !$item->isDir()) unlink($item->getPathname());
        else rmdir($item->getPathname());
    }
    rmdir($root);
}
