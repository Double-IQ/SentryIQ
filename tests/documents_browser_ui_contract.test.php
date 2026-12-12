<?php

declare(strict_types=1);

$ui = file_get_contents(__DIR__ . '/../assets/js/documents_browser_ui.js');
$client = file_get_contents(__DIR__ . '/../assets/js/documents_ciphertext_client.js');
$crypto = file_get_contents(__DIR__ . '/../assets/js/documents_crypto.js');
$vault = file_get_contents(__DIR__ . '/../private_data/vault_engine.php');
$api = file_get_contents(__DIR__ . '/../api/documents-ciphertext.php');
foreach ([$ui, $client, $crypto, $vault, $api] as $source) {
    if (!is_string($source)) throw new RuntimeException('Unable to read browser Documents contract source.');
}
function browserDocumentsContractAssert(bool $condition, string $message): void
{
    if (!$condition) throw new RuntimeException($message);
}

browserDocumentsContractAssert(str_contains($ui, 'deriveRootKeyFromVaultVmk'), 'Documents root key must be derived locally from the Vault VMK.');
browserDocumentsContractAssert(str_contains($ui, 'documents_root_salt') && str_contains($ui, 'documents_root_key_id'), 'Root-key metadata must live inside the encrypted Vault system configuration.');
browserDocumentsContractAssert(str_contains($ui, 'role: \'content\'') && str_contains($ui, 'role: \'metadata\''), 'File content and filename/MIME metadata must be encrypted as distinct roles.');
browserDocumentsContractAssert(str_contains($ui, 'filename: file.name') && str_contains($ui, 'mimeType: file.type'), 'Filename and MIME metadata must be encrypted client-side before upload.');
browserDocumentsContractAssert(str_contains($ui, 'downloadMetadata') && str_contains($ui, 'Decrypt & Download'), 'Document metadata and file content must decrypt in the browser.');
browserDocumentsContractAssert(str_contains($client, 'body: encrypted.ciphertext'), 'Document upload must transmit ciphertext bytes, not plaintext.');
browserDocumentsContractAssert(str_contains($api, 'encrypted_client_side') && !str_contains($api, '\'original_name\''), 'Server storage must not persist document filenames.');
browserDocumentsContractAssert(str_contains($vault, '\'documents_root_salt\' => $documentsRootSalt') && str_contains($vault, '\'documents_root_key_id\' => $documentsRootKeyId'), 'Legacy Vault normalization must preserve encrypted Documents key metadata.');

echo "Browser encrypted Documents UI contract checks passed.\\n";
