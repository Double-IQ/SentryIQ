<?php

declare(strict_types=1);

require_once __DIR__ . '/../cloud/Documents/DocumentDownloadIntegrity.php';

use SentryIQCloud\Documents\DocumentDownloadIntegrity;

function documentDownloadIntegrityAssert(bool $condition, string $message): void
{
    if (!$condition) throw new RuntimeException($message);
}

documentDownloadIntegrityAssert(DocumentDownloadIntegrity::matchesExpectedSize(5, 'hello'), 'Correct decrypted size should pass.');
documentDownloadIntegrityAssert(!DocumentDownloadIntegrity::matchesExpectedSize(4, 'hello'), 'Size mismatch must fail.');
documentDownloadIntegrityAssert(!DocumentDownloadIntegrity::matchesExpectedSize('5', 'hello'), 'String metadata size must fail.');
documentDownloadIntegrityAssert(!DocumentDownloadIntegrity::matchesExpectedSize(0, ''), 'Empty document size must fail.');
documentDownloadIntegrityAssert(!DocumentDownloadIntegrity::matchesExpectedSize(104857601, str_repeat('x', 104857601)), 'Over-limit metadata size must fail.');
echo "Document download integrity tests passed.\n";
