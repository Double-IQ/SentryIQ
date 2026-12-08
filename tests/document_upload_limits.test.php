<?php

declare(strict_types=1);

require_once __DIR__ . '/../cloud/Documents/DocumentUploadLimits.php';

use SentryIQCloud\Documents\DocumentUploadLimits;

function docUploadLimitCheck(bool $condition,string $message):void{if(!$condition)throw new RuntimeException($message);}
docUploadLimitCheck(DocumentUploadLimits::validBatch([1]),'Single small upload should pass.');
docUploadLimitCheck(DocumentUploadLimits::validBatch(array_fill(0,10,intdiv(DocumentUploadLimits::MAX_FILE_BYTES,10))),'Ten-file batch under aggregate cap should pass.');
docUploadLimitCheck(DocumentUploadLimits::validBatch([DocumentUploadLimits::MAX_FILE_BYTES,DocumentUploadLimits::MAX_FILE_BYTES]),'Exact 50 MiB aggregate boundary should pass.');
docUploadLimitCheck(!DocumentUploadLimits::validBatch([DocumentUploadLimits::MAX_FILE_BYTES,DocumentUploadLimits::MAX_FILE_BYTES,1]),'Aggregate one byte over 50 MiB must fail.');
docUploadLimitCheck(!DocumentUploadLimits::validBatch(array_fill(0,11,1)),'More than ten files must fail.');
docUploadLimitCheck(!DocumentUploadLimits::validBatch([DocumentUploadLimits::MAX_FILE_BYTES+1]),'Oversized file must fail.');
docUploadLimitCheck(!DocumentUploadLimits::validBatch([DocumentUploadLimits::MAX_BATCH_BYTES,1]),'Oversized aggregate must fail.');
docUploadLimitCheck(!DocumentUploadLimits::validBatch([0]),'Empty file must fail.');
docUploadLimitCheck(DocumentUploadLimits::matchesActualSize(12,12),'Matching actual size should pass.');
docUploadLimitCheck(!DocumentUploadLimits::matchesActualSize(12,11),'Mismatched actual size should fail.');
docUploadLimitCheck(!DocumentUploadLimits::matchesActualSize(12,false),'Failed size stat should fail.');
echo "Document upload limit tests passed.\n";
