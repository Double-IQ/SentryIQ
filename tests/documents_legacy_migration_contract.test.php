<?php

declare(strict_types=1);

$api = file_get_contents(__DIR__ . '/../api/documents-legacy.php');
$ui = file_get_contents(__DIR__ . '/../assets/js/documents_browser_ui.js');
$legacyRoutes = [
    file_get_contents(__DIR__ . '/../documents.php'),
    file_get_contents(__DIR__ . '/../app/Documents/Upload.php'),
    file_get_contents(__DIR__ . '/../app/Documents/Download.php'),
    file_get_contents(__DIR__ . '/../app/Documents/Delete.php'),
];
foreach (array_merge([$api, $ui], $legacyRoutes) as $source) {
    if (!is_string($source)) throw new RuntimeException('Unable to read legacy Documents migration contract source.');
}
function legacyDocumentsMigrationAssert(bool $condition, string $message): void
{
    if (!$condition) throw new RuntimeException($message);
}

legacyDocumentsMigrationAssert(str_contains($api, 'sentryiq_require_browser_auth();'), 'Legacy migration endpoints must require a verified browser Vault session.');
legacyDocumentsMigrationAssert(str_contains($api, 'sentryiq_require_browser_fresh_auth();'), 'Deleting a legacy plaintext copy must require fresh browser authentication.');
legacyDocumentsMigrationAssert(str_contains($legacyRoutes[0], "header('Location: vault_browser_login.php'") && str_contains($legacyRoutes[1], "header('Location: ../../vault_browser_login.php'") && str_contains($legacyRoutes[2], "header('Location: ../../vault_browser_login.php'") && str_contains($legacyRoutes[3], "header('Location: ../../vault_browser_login.php'"), 'Legacy Documents pages and plaintext CRUD routes must redirect to browser-only Documents.');
legacyDocumentsMigrationAssert(str_contains($api, 'realpath($filesDirectory) !== $filesDirectory') && str_contains($api, 'fileperms($filesDirectory)'), 'Legacy file storage must be canonical and private.');
legacyDocumentsMigrationAssert(str_contains($api, 'encrypted_client_side') && str_contains($api, 'X-SentryIQ-Legacy-Document-Metadata'), 'Legacy listing must skip new ciphertext objects and expose migration metadata only to the authenticated browser.');
legacyDocumentsMigrationAssert(str_contains($api, '$store->remove($id)') && str_contains($api, '$quarantine = $filesDirectory') && str_contains($api, '@unlink($quarantine)'), 'Legacy deletion must quarantine the plaintext file, remove its metadata entry, and remove the live storage path after migration.');
legacyDocumentsMigrationAssert(str_contains($api, '@rename($quarantine, $meta[\'path\'])'), 'Legacy deletion must restore the original plaintext file if metadata removal fails.');
legacyDocumentsMigrationAssert(str_contains($ui, 'api/documents-legacy.php?action=list') && str_contains($ui, 'Encrypt & Migrate'), 'Browser UI must enumerate legacy files and offer migration.');
legacyDocumentsMigrationAssert(str_contains($ui, 'legacySourceId: item.id') && str_contains($ui, 'old server plaintext copy deleted'), 'Migration must record the encrypted source mapping and confirm old plaintext removal.');
legacyDocumentsMigrationAssert(str_contains($ui, 'EncryptedDocumentsClient.upload(contentId, plaintext'), 'Legacy plaintext must be encrypted locally before upload.');
legacyDocumentsMigrationAssert(str_contains($ui, 'action: \'delete\''), 'Legacy source deletion must be CSRF-protected after successful encrypted upload.');
legacyDocumentsMigrationAssert(str_contains($ui, 'try { await initialize(); } catch (_) {}') && str_contains($ui, 'legacySourceId: item.id'), 'Committed encrypted migrations must refresh the index so retries can delete only the remaining legacy plaintext.');
legacyDocumentsMigrationAssert(str_contains($ui, 'if (encryptedMetadata) encryptedMetadata.fill(0);'), 'Migration must clear the encrypted metadata plaintext buffer after upload or failure.');

echo "Legacy Documents browser migration contract checks passed.\\n";
