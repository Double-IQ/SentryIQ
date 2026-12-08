<?php

declare(strict_types=1);

require_once __DIR__ . '/../cloud/Documents/DocumentUploadLimits.php';

use SentryIQCloud\Documents\DocumentUploadLimits;

function documentUploadLimitsAssert(bool $condition, string $message): void
{
    if (!$condition) throw new RuntimeException($message);
}

documentUploadLimitsAssert(DocumentUploadLimits::validBatch([1]), 'Small upload batch should pass.');
documentUploadLimitsAssert(DocumentUploadLimits::validBatch(array_fill(0, 10, 20 * 1024 * 1024)), 'Ten files totaling exactly 200 MiB should pass aggregate cap.');
documentUploadLimitsAssert(!DocumentUploadLimits::validBatch(array_fill(0, 11, 1)), 'More than ten files should fail.');
documentUploadLimitsAssert(!DocumentUploadLimits::validBatch([DocumentUploadLimits::MAX_FILE_BYTES + 1]), 'Single oversized file should fail.');
documentUploadLimitsAssert(!DocumentUploadLimits::validBatch([DocumentUploadLimits::MAX_FILE_BYTES, DocumentUploadLimits::MAX_FILE_BYTES, 1]), 'Aggregate batch over 200 MiB should fail even when every file is individually valid.');
documentUploadLimitsAssert(!DocumentUploadLimits::validBatch([0]), 'Empty file should fail.');
documentUploadLimitsAssert(!DocumentUploadLimits::validBatch(['1024']), 'String sizes should fail strict validation.');
documentUploadLimitsAssert(DocumentUploadLimits::matchesActualSize(1024, 1024), 'Matching reported and actual size should pass.');
documentUploadLimitsAssert(!DocumentUploadLimits::matchesActualSize(1024, 1023), 'Mismatched actual size should fail.');
documentUploadLimitsAssert(!DocumentUploadLimits::matchesActualSize(1024, false), 'Unreadable actual size should fail.');
documentUploadLimitsAssert(!DocumentUploadLimits::matchesActualSize(DocumentUploadLimits::MAX_FILE_BYTES + 1, DocumentUploadLimits::MAX_FILE_BYTES + 1), 'Oversized reported size should fail.');
echo "Document upload batch limit tests passed.\n";
