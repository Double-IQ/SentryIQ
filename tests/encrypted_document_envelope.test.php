<?php

declare(strict_types=1);

require_once __DIR__ . '/../cloud/Documents/EncryptedDocumentEnvelope.php';

use SentryIQCloud\Documents\EncryptedDocumentEnvelope;

function encryptedDocumentCheck(bool $condition, string $message): void
{
    if (!$condition) throw new RuntimeException($message);
}

function encryptedDocumentReject(callable $operation, string $message): void
{
    try { $operation(); } catch (InvalidArgumentException) { return; }
    throw new RuntimeException($message);
}

$envelope = [
    'version' => 1,
    'domain' => 'documents',
    'suite' => 'HKDF-SHA-256+A256GCM',
    'object_id' => str_repeat('a', 32),
    'role' => 'content',
    'domain_epoch' => 3,
    'root_key_id' => 'documents-root-01',
    'dek_id' => 'document-dek-0001',
    'nonce' => rtrim(strtr(base64_encode(random_bytes(12)), '+/', '-_'), '='),
    'wrap_salt' => rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '='),
    'wrap_nonce' => rtrim(strtr(base64_encode(random_bytes(12)), '+/', '-_'), '='),
    'wrapped_dek' => rtrim(strtr(base64_encode(random_bytes(48)), '+/', '-_'), '='),
];

$validated = EncryptedDocumentEnvelope::validate($envelope, 32);
encryptedDocumentCheck($validated === $envelope, 'Valid envelope should be preserved exactly.');

$bad = $envelope; $bad['version'] = 2;
encryptedDocumentReject(fn() => EncryptedDocumentEnvelope::validate($bad, 32), 'Unknown versions must be rejected.');
$bad = $envelope; $bad['object_id'] = '../private';
encryptedDocumentReject(fn() => EncryptedDocumentEnvelope::validate($bad, 32), 'Non-opaque object IDs must be rejected.');
$bad = $envelope; $bad['original_name'] = 'secret.pdf';
encryptedDocumentReject(fn() => EncryptedDocumentEnvelope::validate($bad, 32), 'Cleartext metadata fields must be rejected.');
$bad = $envelope; $bad['nonce'] = 'AA';
encryptedDocumentReject(fn() => EncryptedDocumentEnvelope::validate($bad, 32), 'Malformed nonce lengths must be rejected.');
$bad = $envelope;
$alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
$last = substr($bad['wrap_salt'], -1);
$index = strpos($alphabet, $last);
$bad['wrap_salt'] = substr($bad['wrap_salt'], 0, -1) . $alphabet[$index ^ 1];
encryptedDocumentReject(fn() => EncryptedDocumentEnvelope::validate($bad, 32), 'Non-canonical base64url encodings must be rejected.');
$bad = $envelope; $bad['role'] = 'filename';
encryptedDocumentReject(fn() => EncryptedDocumentEnvelope::validate($bad, 32), 'Unknown object roles must be rejected.');
encryptedDocumentReject(fn() => EncryptedDocumentEnvelope::validate($envelope, 15), 'Ciphertexts shorter than a GCM tag must be rejected.');
encryptedDocumentReject(fn() => EncryptedDocumentEnvelope::validate($envelope, EncryptedDocumentEnvelope::MAX_CIPHERTEXT_BYTES + 1), 'Oversized ciphertexts must be rejected.');

echo "Encrypted document envelope validation tests passed.\n";
