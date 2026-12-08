<?php

declare(strict_types=1);

require_once __DIR__ . '/../cloud/Documents/DocumentEncryptedDownloadLimits.php';

use SentryIQCloud\Documents\DocumentEncryptedDownloadLimits;

function documentEncryptedDownloadLimitCheck(bool $condition, string $message): void
{
    if (!$condition) throw new RuntimeException($message);
}

documentEncryptedDownloadLimitCheck(DocumentEncryptedDownloadLimits::validSize(1), 'Small encrypted envelopes should be accepted.');
documentEncryptedDownloadLimitCheck(DocumentEncryptedDownloadLimits::validSize(140 * 1024 * 1024), 'Envelope size cap should be inclusive.');
documentEncryptedDownloadLimitCheck(!DocumentEncryptedDownloadLimits::validSize(0), 'Empty envelopes should be rejected.');
documentEncryptedDownloadLimitCheck(!DocumentEncryptedDownloadLimits::validSize(140 * 1024 * 1024 + 1), 'Oversized envelopes should be rejected.');
documentEncryptedDownloadLimitCheck(!DocumentEncryptedDownloadLimits::validSize(false), 'Failed filesize checks should be rejected.');

$root = sys_get_temp_dir() . '/sentryiq-envelope-read-' . bin2hex(random_bytes(8));
if (!mkdir($root, 0700, true)) throw new RuntimeException('Unable to prepare envelope read test workspace.');
try {
    $path = $root . '/blob.enc';
    file_put_contents($path, 'encrypted-envelope');
    documentEncryptedDownloadLimitCheck(DocumentEncryptedDownloadLimits::readBoundedFile($path) === 'encrypted-envelope', 'A canonical small envelope should read safely.');
    $link = $root . '/linked.enc';
    if (!symlink($path, $link)) throw new RuntimeException('Unable to create envelope symlink fixture.');
    documentEncryptedDownloadLimitCheck(DocumentEncryptedDownloadLimits::readBoundedFile($link) === false, 'A symlinked envelope must fail closed.');
    unlink($link);
    unlink($path);
} finally {
    if (is_link($root . '/linked.enc')) unlink($root . '/linked.enc');
    if (is_file($root . '/blob.enc')) unlink($root . '/blob.enc');
    rmdir($root);
}

echo "Encrypted document download size limits passed.\n";
