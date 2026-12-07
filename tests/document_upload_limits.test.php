<?php

declare(strict_types=1);

require_once __DIR__ . '/../cloud/Documents/DocumentUploadLimits.php';

use SentryIQCloud\\Documents\\DocumentUploadLimits;

function documentUploadLimitsAssert(bool $condition, string $message): void
{
    if (!$condition) throw new RuntimeException($message);
}

documentUploadLimitsAssert(DocumentUploadLimits::validBatch([1]), 'A single small upload should pass.');
documentUploadLimitsAssert(DocumentUploadLimits::validBatch(array_fill(0, 10, 1024)), 'Ten small uploads should pass.');
documentUploadLimitsAssert(!DocumentUploadLimits::validBatch(array_fill(0, 11, 1)), 'More than ten uploads must fail.');
documentUploadLimitsAssert(!DocumentUploadLimits::validBatch([DocumentUploadLimits::MAX_FILE_BYTES + 1]), 'An oversized file must fail.');
documentUploadLimitsAssert(!DocumentUploadLimits::validBatch([DocumentUploadLimits::MAX_BATCH_BYTES, 1]), 'An oversized aggregate batch must fail.');
documentUploadLimitsAssert(DocumentUploadLimits::matchesActualSize(10, 10), 'Matching reported and actual sizes should pass.');
documentUploadLimitsAssert(!DocumentUploadLimits::matchesActualSize(10, 9), 'Mismatched reported and actual sizes must fail.');
documentUploadLimitsAssert(!DocumentUploadLimits::matchesActualSize(10, false), 'Unreadable temporary file size must fail.');
echo "Document upload limit tests passed.\\n";
