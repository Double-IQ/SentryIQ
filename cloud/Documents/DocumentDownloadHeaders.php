<?php

declare(strict_types=1);

namespace SentryIQCloud\Documents;

final class DocumentDownloadHeaders
{
    public static function contentDisposition(string $disposition, string $filename): string
    {
        if (!in_array($disposition, ['inline', 'attachment'], true)) {
            $disposition = 'attachment';
        }

        $filename = preg_replace('/[\\x00-\\x1F\\x7F]+/u', '', $filename) ?? '';
        $filename = str_replace(['/', chr(92)], '_', $filename);
        $filename = trim($filename, " .\\t\\n\\r\\0\\x0B");
        if ($filename === '' || $filename === '.' || $filename === '..') {
            $filename = 'Document';
        }

        $fallback = preg_replace('/[^A-Za-z0-9._-]+/', '_', $filename) ?? 'Document';
        $fallback = trim($fallback, '._-');
        if ($fallback === '') $fallback = 'Document';

        return $disposition
            . '; filename="' . addcslashes($fallback, "\\\\\\\"") . '"'
            . "; filename*=UTF-8''" . rawurlencode($filename);
    }
}
