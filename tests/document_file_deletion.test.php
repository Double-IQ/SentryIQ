<?php

declare(strict_types=1);

require_once __DIR__ . '/../cloud/Documents/DocumentFileDeletion.php';

use SentryIQCloud\Documents\DocumentFileDeletion;

function documentFileDeletionAssert(bool $condition, string $message): void
{
    if (!$condition) throw new RuntimeException($message);
}

function documentFileDeletionReject(callable $operation, string $message): void
{
    try { $operation(); } catch (RuntimeException) { return; }
    throw new RuntimeException($message);
}

$root = sys_get_temp_dir() . '/sentryiq-document-delete-' . bin2hex(random_bytes(8));
if (!mkdir($root, 0700, true)) throw new RuntimeException('Unable to prepare document deletion test directory.');
$file = $root . '/encrypted.bin';
$outside = $root . '/outside.bin';
try {
    file_put_contents($file, random_bytes(256));
    chmod($file, 0600);
    DocumentFileDeletion::delete($file);
    documentFileDeletionAssert(!file_exists($file), 'Existing encrypted blob should be deleted.');
    DocumentFileDeletion::delete($file);
    documentFileDeletionAssert(!file_exists($file), 'Missing encrypted blob deletion should be idempotent.');

    file_put_contents($outside, 'outside target remains');
    if (symlink($outside, $file)) {
        documentFileDeletionReject(fn() => DocumentFileDeletion::delete($file), 'Symlinked encrypted blob must be rejected.');
        documentFileDeletionAssert(file_get_contents($outside) === 'outside target remains', 'Deletion must not follow symlink to external target.');
    }

    $publicFile = $root . '/public.bin';
    file_put_contents($publicFile, 'private deletion fixture');
    chmod($publicFile, 0644);
    documentFileDeletionReject(fn() => DocumentFileDeletion::delete($publicFile), 'Group/world-readable blob must fail closed.');
    documentFileDeletionAssert(file_exists($publicFile), 'Rejected deletion must preserve the blob.');
    echo "Fail-closed document deletion tests passed.\n";
} finally {
    foreach (glob($root . '/*') ?: [] as $item) {
        if (is_link($item) || is_file($item)) unlink($item);
    }
    rmdir($root);
}
