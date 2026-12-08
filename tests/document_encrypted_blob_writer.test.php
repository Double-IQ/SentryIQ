<?php

declare(strict_types=1);

require_once __DIR__ . '/../cloud/Documents/DocumentEncryptedBlobWriter.php';

use SentryIQCloud\Documents\DocumentEncryptedBlobWriter;

function encryptedBlobWriterAssert(bool $condition, string $message): void
{
    if (!$condition) throw new RuntimeException($message);
}

$root = sys_get_temp_dir() . '/sentryiq-encrypted-blob-' . bin2hex(random_bytes(8));
if (!mkdir($root, 0700, true)) throw new RuntimeException('Unable to prepare encrypted blob test directory.');
$target = $root . '/document.bin';
$outside = $root . '/outside.bin';
$payload = random_bytes(8192);
try {
    DocumentEncryptedBlobWriter::write($target, $payload);
    encryptedBlobWriterAssert(is_file($target), 'Writer should create a committed encrypted blob.');
    encryptedBlobWriterAssert(file_get_contents($target) === $payload, 'Writer should commit the exact full encrypted payload.');
    encryptedBlobWriterAssert((int)filesize($target) === strlen($payload), 'Committed blob size must match exact payload size.');
    encryptedBlobWriterAssert(((int)fileperms($target) & 0077) === 0, 'Committed blob permissions must be owner-only.');

    $existingRejected = false;
    try {
        DocumentEncryptedBlobWriter::write($target, random_bytes(1024));
    } catch (RuntimeException) {
        $existingRejected = true;
    }
    encryptedBlobWriterAssert($existingRejected, 'Existing destination must not be overwritten.');
    encryptedBlobWriterAssert(file_get_contents($target) === $payload, 'Failed duplicate commit must preserve existing encrypted blob.');

    file_put_contents($outside, 'must remain untouched');
    unlink($target);
    if (symlink($outside, $target)) {
        $rejected = false;
        try {
            DocumentEncryptedBlobWriter::write($target, $payload);
        } catch (RuntimeException) {
            $rejected = true;
        }
        encryptedBlobWriterAssert($rejected, 'Symlinked destination must be rejected.');
        encryptedBlobWriterAssert(file_get_contents($outside) === 'must remain untouched', 'Writer must never overwrite a symlink target.');
    }

    $emptyRejected = false;
    try {
        DocumentEncryptedBlobWriter::write($root . '/empty.bin', '');
    } catch (RuntimeException) {
        $emptyRejected = true;
    }
    encryptedBlobWriterAssert($emptyRejected, 'Empty encrypted payload must be rejected.');
    echo "Atomic encrypted document blob writer tests passed.\n";
} finally {
    foreach (glob($root . '/*') ?: [] as $path) {
        if (is_link($path) || is_file($path)) unlink($path);
    }
    rmdir($root);
}
