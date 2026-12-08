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

echo "Encrypted document download size limits passed.\\n";
