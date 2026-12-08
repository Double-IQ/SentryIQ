<?php

declare(strict_types=1);

require_once __DIR__ . '/../cloud/Documents/DocumentUploadReader.php';

use SentryIQCloud\Documents\DocumentUploadReader;

function documentUploadReaderAssert(bool $condition, string $message): void
{
    if (!$condition) throw new RuntimeException($message);
}

function documentUploadReaderReject(callable $operation, string $message): void
{
    try { $operation(); } catch (RuntimeException) { return; }
    throw new RuntimeException($message);
}

$root = sys_get_temp_dir() . '/sentryiq-upload-reader-' . bin2hex(random_bytes(8));
if (!mkdir($root, 0700, true)) throw new RuntimeException('Unable to prepare upload reader test directory.');
$path = $root . '/upload.tmp';
$outside = $root . '/outside.tmp';
$payload = random_bytes(8192);
try {
    file_put_contents($path, $payload);
    documentUploadReaderAssert(DocumentUploadReader::read($path, strlen($payload)) === $payload, 'Reader must return exact upload bytes.');
    documentUploadReaderReject(fn() => DocumentUploadReader::read($path, strlen($payload) - 1), 'Reported-size mismatch must be rejected.');
    documentUploadReaderReject(fn() => DocumentUploadReader::read($path, DocumentUploadReader::MAX_FILE_BYTES + 1), 'Oversized upload must be rejected before read.');

    file_put_contents($outside, 'outside upload source');
    unlink($path);
    if (symlink($outside, $path)) {
        documentUploadReaderReject(fn() => DocumentUploadReader::read($path, strlen('outside upload source')), 'Symlinked upload temp path must be rejected.');
    }
    echo "Inode-safe bounded document upload reader tests passed.\n";
} finally {
    foreach (glob($root . '/*') ?: [] as $item) {
        if (is_link($item) || is_file($item)) unlink($item);
    }
    rmdir($root);
}
