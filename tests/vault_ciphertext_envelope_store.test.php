<?php

declare(strict_types=1);

require_once __DIR__ . '/../app/Vault/CiphertextEnvelopeStore.php';

use SentryIQ\Vault\CiphertextEnvelopeStore;

function vaultTransportAssert(bool $ok, string $message): void
{
    if (!$ok) throw new RuntimeException($message);
}
function vaultTransportReject(callable $operation, string $message, ?string $expected = null): void
{
    try { $operation(); } catch (Throwable $error) {
        if ($expected !== null && $error->getMessage() !== $expected) throw $error;
        return;
    }
    throw new RuntimeException($message);
}
function vaultTransportEnvelope(): array
{
    $kdf = ['name' => 'argon2id13', 'opslimit' => 3, 'memlimit' => 32 * 1024 * 1024, 'salt' => base64_encode(random_bytes(16))];
    $cipher = ['name' => 'aes-256-gcm', 'nonce_bytes' => 12, 'tag_bytes' => 16];
    $aad = json_encode(['version' => 3, 'kdf' => $kdf, 'cipher' => $cipher], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
    return [
        'version' => 3,
        'kdf' => $kdf,
        'key_wrap' => [
            'version' => 1, 'cipher' => 'aes-256-gcm',
            'aad' => base64_encode('SentryIQ VMK password wrap v1'),
            'nonce' => base64_encode(random_bytes(12)),
            'tag' => base64_encode(random_bytes(16)),
            'ciphertext' => base64_encode(random_bytes(32)),
        ],
        'recovery_wrap' => [
            'version' => 1, 'cipher' => 'aes-256-gcm',
            'kdf' => ['name' => 'argon2id13', 'opslimit' => 3, 'memlimit' => 32 * 1024 * 1024, 'salt' => base64_encode(random_bytes(16))],
            'aad' => base64_encode('SentryIQ VMK recovery wrap v1'),
            'nonce' => base64_encode(random_bytes(12)),
            'tag' => base64_encode(random_bytes(16)),
            'ciphertext' => base64_encode(random_bytes(32)),
        ],
        'cipher' => $cipher,
        'aad' => base64_encode($aad),
        'nonce' => base64_encode(random_bytes(12)),
        'tag' => base64_encode(random_bytes(16)),
        'ciphertext' => base64_encode(random_bytes(128)),
    ];
}

$directory = sys_get_temp_dir() . '/sentryiq-vault-transport-' . bin2hex(random_bytes(8));
if (!mkdir($directory, 0700) || !chmod($directory, 0700)) throw new RuntimeException('Unable to create test directory.');
try {
    $envelope = vaultTransportEnvelope();
    $raw = json_encode($envelope, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
    file_put_contents($directory . '/passwords.enc', $raw, LOCK_EX);
    chmod($directory . '/passwords.enc', 0600);

    $store = new CiphertextEnvelopeStore($directory);
    $initial = $store->read();
    vaultTransportAssert($initial['envelope'] === $envelope, 'GET must preserve the encrypted envelope without decrypting it.');
    vaultTransportAssert(hash_equals(hash('sha256', $raw), $initial['revision']), 'Revision must bind the exact stored envelope bytes.');

    $replacement = $envelope;
    $replacement['nonce'] = base64_encode(random_bytes(12));
    $replacement['ciphertext'] = base64_encode(random_bytes(160));
    $saved = $store->replace($replacement, $initial['revision']);
    vaultTransportAssert($saved['revision'] !== $initial['revision'], 'Successful replacement must advance the revision.');
    vaultTransportAssert($store->read()['envelope'] === $replacement, 'Replacement must persist the exact ciphertext envelope.');
    vaultTransportReject(fn() => $store->replace($envelope, $initial['revision']), 'A stale revision must be rejected.', 'revision_conflict');

    $bad = $replacement; $bad['version'] = 4;
    vaultTransportReject(fn() => CiphertextEnvelopeStore::validateEnvelope($bad), 'Unknown envelope versions must be rejected.');
    $bad = $replacement; $bad['aad'] = base64_encode('wrong');
    vaultTransportReject(fn() => CiphertextEnvelopeStore::validateEnvelope($bad), 'AAD mismatch must be rejected.');
    $bad = $replacement; $bad['ciphertext'] = 'not base64!';
    vaultTransportReject(fn() => CiphertextEnvelopeStore::validateEnvelope($bad), 'Malformed ciphertext encoding must be rejected.');
    $bad = $replacement; $bad['cleartext_records'] = [];
    vaultTransportReject(fn() => CiphertextEnvelopeStore::validateEnvelope($bad), 'Unknown fields and plaintext payloads must be rejected.');

    $changedWrapper = $replacement;
    $changedWrapper['key_wrap']['ciphertext'] = base64_encode(random_bytes(32));
    vaultTransportReject(fn() => $store->replace($changedWrapper, $saved['revision']), 'Password wrapper changes must be rejected.', 'Key wrappers cannot be changed by this endpoint.');

    $recoveryRemoved = $replacement;
    unset($recoveryRemoved['recovery_wrap']);
    vaultTransportReject(fn() => $store->replace($recoveryRemoved, $saved['revision']), 'Recovery wrapper removal must be rejected.', 'Key wrappers cannot be changed by this endpoint.');

    $diskBefore = file_get_contents($directory . '/passwords.enc');
    vaultTransportAssert(is_string($diskBefore) && json_decode($diskBefore, true) === $replacement, 'Rejected writes must not alter the stored envelope.');
    echo "Ciphertext-only Vault envelope store tests passed.\n";
} finally {
    foreach (glob($directory . '/.*') ?: [] as $path) if (is_file($path) && !is_link($path)) @unlink($path);
    @unlink($directory . '/passwords.enc');
    @rmdir($directory);
}
