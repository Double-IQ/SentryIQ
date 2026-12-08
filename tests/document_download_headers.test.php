<?php

declare(strict_types=1);

require_once __DIR__ . '/../cloud/Documents/DocumentDownloadHeaders.php';

use SentryIQCloud\Documents\DocumentDownloadHeaders;

function documentHeaderAssert(bool $condition, string $message): void
{
    if (!$condition) throw new RuntimeException($message);
}

$header = DocumentDownloadHeaders::contentDisposition('attachment', "../../Quarterly \"report\" – résumé.pdf\r\nX-Evil: yes");
documentHeaderAssert(str_starts_with($header, 'attachment; filename="'), 'Attachment disposition should be retained.');
documentHeaderAssert(!str_contains($header, "\r") && !str_contains($header, "\n"), 'Header must not contain line breaks.');
documentHeaderAssert(!str_contains($header, '../') && !str_contains($header, '..\\'), 'Header must not contain path traversal segments.');
documentHeaderAssert(str_contains($header, "filename*=UTF-8''"), 'UTF-8 filename parameter should be present.');
documentHeaderAssert(str_contains($header, '%E2%80%93'), 'UTF-8 filename should be percent encoded.');
documentHeaderAssert(str_contains(DocumentDownloadHeaders::contentDisposition('invalid', ''), 'attachment; filename="Document"'), 'Invalid disposition and empty name should fail safely.');
echo "Document download header tests passed.\n";
