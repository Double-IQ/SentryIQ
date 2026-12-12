<?php

declare(strict_types=1);

$source = file_get_contents(__DIR__ . '/../api/documents-ciphertext.php');
if (!is_string($source)) throw new RuntimeException('Unable to read encrypted Documents API source.');

function documentsCipherApiAssert(bool $condition, string $message): void
{
    if (!$condition) throw new RuntimeException($message);
}

documentsCipherApiAssert(str_contains($source, 'sentryiq_require_browser_auth();'), 'Encrypted Documents API must require the existing authenticated gate.');
documentsCipherApiAssert(str_contains($source, 'sentryiq_docs_cipher_csrf();'), 'Every mutation must validate CSRF.');
documentsCipherApiAssert(str_contains($source, 'EncryptedDocumentEnvelope::validate'), 'The endpoint must validate the strict ciphertext envelope.');
documentsCipherApiAssert(str_contains($source, 'MAX_CIPHERTEXT_BYTES'), 'Ciphertext size must remain bounded.');
documentsCipherApiAssert(str_contains($source, 'X-SentryIQ-Document-Envelope'), 'Download must return the encryption envelope separately from opaque bytes.');
documentsCipherApiAssert(str_contains($source, '@link($temporary, $target)'), 'Create-only hard-link commit must prevent overwrite races.');
documentsCipherApiAssert(str_contains($source, 'is_link($directory)'), 'Storage paths must reject symbolic links.');
documentsCipherApiAssert(str_contains($source, "'encrypted_client_side' => true"), 'Stored metadata must mark ciphertext-only objects.');
documentsCipherApiAssert(str_contains($source, "\$quarantine = \$filesDirectory . '/.delete-'") && str_contains($source, "@rename(\$quarantine, \$path)"), 'Encrypted document deletion must quarantine bytes and roll back if metadata removal fails.');
documentsCipherApiAssert(!str_contains($source, "'original_name'"), 'Server metadata must not persist cleartext document names.');
documentsCipherApiAssert(!str_contains($source, "'mime' =>"), 'Server metadata must not persist cleartext MIME metadata.');

echo "Encrypted Documents ciphertext API contract checks passed.\\n";
