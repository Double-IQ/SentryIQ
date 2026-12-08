<?php

declare(strict_types=1);

require_once __DIR__ . '/../cloud/Documents/DocumentEncryptedDownloadLimits.php';

use SentryIQCloud\Documents\DocumentEncryptedDownloadLimits;

function docEnvelopeCheck(bool $condition,string $message):void{if(!$condition)throw new RuntimeException($message);}
docEnvelopeCheck(DocumentEncryptedDownloadLimits::validSize(1),'Small envelope should pass.');
docEnvelopeCheck(DocumentEncryptedDownloadLimits::validSize(DocumentEncryptedDownloadLimits::MAX_ENVELOPE_BYTES),'Inclusive envelope cap should pass.');
docEnvelopeCheck(!DocumentEncryptedDownloadLimits::validSize(0),'Empty envelope should fail.');
docEnvelopeCheck(!DocumentEncryptedDownloadLimits::validSize(DocumentEncryptedDownloadLimits::MAX_ENVELOPE_BYTES+1),'Oversized envelope should fail.');
docEnvelopeCheck(!DocumentEncryptedDownloadLimits::validSize(false),'Failed stat should fail.');
echo "Encrypted document envelope limit tests passed.\n";
