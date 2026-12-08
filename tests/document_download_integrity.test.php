<?php

declare(strict_types=1);

require_once __DIR__ . '/../cloud/Documents/DocumentUploadLimits.php';
require_once __DIR__ . '/../cloud/Documents/DocumentDownloadIntegrity.php';

use SentryIQCloud\Documents\DocumentDownloadIntegrity;

function docIntegrityCheck(bool $condition,string $message):void{if(!$condition)throw new RuntimeException($message);}
docIntegrityCheck(DocumentDownloadIntegrity::validExpectedSize(1),'Positive expected size should pass.');
docIntegrityCheck(DocumentDownloadIntegrity::validExpectedSize(104857600),'100 MiB expected size should pass.');
docIntegrityCheck(!DocumentDownloadIntegrity::validExpectedSize(0),'Zero expected size should fail.');
docIntegrityCheck(!DocumentDownloadIntegrity::validExpectedSize('10'),'String size should fail.');
docIntegrityCheck(!DocumentDownloadIntegrity::validExpectedSize(104857601),'Over-limit expected size should fail.');
docIntegrityCheck(DocumentDownloadIntegrity::matchesExpectedSize(4,'data'),'Matching plaintext size should pass.');
docIntegrityCheck(!DocumentDownloadIntegrity::matchesExpectedSize(5,'data'),'Plaintext size mismatch should fail.');
echo "Document download integrity tests passed.\n";
