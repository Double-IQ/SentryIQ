<?php

declare(strict_types=1);

require_once __DIR__ . '/../cloud/Documents/DocumentEncryptedDownloadReader.php';

use SentryIQCloud\Documents\DocumentEncryptedDownloadReader;
use SentryIQCloud\Documents\DocumentEncryptedDownloadLimits;

function encryptedDownloadReaderAssert(bool $condition, string $message): void
{
    if (!$condition) throw new RuntimeException($message);
}

$root = sys_get_temp_dir() . '/sentryiq-download-reader-' . bin2hex(random_bytes(8));
if (!mkdir($root, 0700, true)) throw new RuntimeException('Unable to prepare download reader test directory.');
$path = $root . '/blob.bin';
$outside = $root . '/outside.bin';
$payload = random_bytes(4096);
try {
    file_put_contents($path, $payload);
    chmod($path, 0600);
    encryptedDownloadReaderAssert(DocumentEncryptedDownloadReader::read($path) === $payload, 'Reader must return exact bounded encrypted contents.');

    chmod($path, 0644);
    $permissionRejected = false;
    try { DocumentEncryptedDownloadReader::read($path); } catch (RuntimeException) { $permissionRejected = true; }
    encryptedDownloadReaderAssert($permissionRejected, 'Group/world-readable encrypted blobs must fail closed.');

    chmod($path, 0600);
    file_put_contents($outside, 'outside file must remain unchanged');
    unlink($path);
    if (symlink($outside, $path)) {
        $symlinkRejected = false;
        try { DocumentEncryptedDownloadReader::read($path); } catch (RuntimeException) { $symlinkRejected = true; }
        encryptedDownloadReaderAssert($symlinkRejected, 'Symlinked encrypted blob must fail closed.');
        encryptedDownloadReaderAssert(file_get_contents($outside) === 'outside file must remain unchanged', 'Reader must not follow a symlink to external content.');
    }

    $large = $root . '/large.bin';
    $handle = fopen($large, 'wb');
    if ($handle === false || !ftruncate($handle, DocumentEncryptedDownloadLimits::MAX_ENVELOPE_BYTES + 1)) {
        throw new RuntimeException('Unable to prepare oversized sparse file fixture.');
    }
    fclose($handle);
    chmod($large, 0600);
    $sizeRejected = false;
    try { DocumentEncryptedDownloadReader::read($large); } catch (RuntimeException) { $sizeRejected = true; }
    encryptedDownloadReaderAssert($sizeRejected, 'Oversized encrypted envelope must be rejected before read.');
    echo "Inode-safe encrypted document download reader tests passed.\n";
} finally {
    foreach (glob($root . '/*') ?: [] as $item) {
        if (is_link($item) || is_file($item)) unlink($item);
    }
    rmdir($root);
}
