<?php

declare(strict_types=1);

require_once __DIR__ . '/../cloud/Documents/DocumentOriginalName.php';

use SentryIQCloud\Documents\DocumentOriginalName;

function documentOriginalNameCheck(bool $condition, string $message): void
{
    if (!$condition) throw new RuntimeException($message);
}

documentOriginalNameCheck(DocumentOriginalName::normalize('../report.pdf', 'pdf') === 'report.pdf', 'Unix path components must not be retained in display names.');
documentOriginalNameCheck(DocumentOriginalName::normalize('C:\\\\private\\\\report.pdf', 'pdf') === 'report.pdf', 'Windows path components must not be retained in display names.');
documentOriginalNameCheck(DocumentOriginalName::normalize("bad\0name\n.pdf", 'pdf') === 'badname.pdf', 'Control characters must be removed.');
documentOriginalNameCheck(DocumentOriginalName::normalize('   ', 'pdf') === 'Document.pdf', 'Empty names must receive a safe fallback.');
documentOriginalNameCheck(strlen(DocumentOriginalName::normalize(str_repeat('a', 300) . '.pdf', 'pdf')) <= 255, 'Display names must be bounded to 255 bytes.');
echo "Document original name validation tests passed.\n";
