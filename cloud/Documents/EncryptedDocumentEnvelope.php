<?php

declare(strict_types=1);

namespace SentryIQCloud\Documents;

use InvalidArgumentException;

final class EncryptedDocumentEnvelope
{
    public const MAX_CIPHERTEXT_BYTES = 100 * 1024 * 1024 + 16;

    public static function validate(array $envelope, int $ciphertextBytes): array
    {
        $required = [
            'version', 'domain', 'suite', 'object_id', 'role', 'domain_epoch',
            'root_key_id', 'dek_id', 'nonce', 'wrap_salt', 'wrap_nonce', 'wrapped_dek',
        ];
        $keys = array_keys($envelope);
        sort($keys);
        $expected = $required;
        sort($expected);
        if ($keys !== $expected) {
            throw new InvalidArgumentException('Encrypted document envelope fields are invalid.');
        }
        if (($envelope['version'] ?? null) !== 1
            || ($envelope['domain'] ?? null) !== 'documents'
            || ($envelope['suite'] ?? null) !== 'HKDF-SHA-256+A256GCM') {
            throw new InvalidArgumentException('Encrypted document envelope suite is unsupported.');
        }
        if (!is_string($envelope['object_id']) || !preg_match('/^[a-f0-9]{32}$/', $envelope['object_id'])) {
            throw new InvalidArgumentException('Encrypted document object identifier is invalid.');
        }
        if (!in_array($envelope['role'], ['content', 'metadata'], true)) {
            throw new InvalidArgumentException('Encrypted document object role is invalid.');
        }
        if (!is_int($envelope['domain_epoch']) || $envelope['domain_epoch'] < 1 || $envelope['domain_epoch'] > 2147483647) {
            throw new InvalidArgumentException('Encrypted document domain epoch is invalid.');
        }
        foreach (['root_key_id', 'dek_id'] as $field) {
            if (!is_string($envelope[$field]) || !preg_match('/^[A-Za-z0-9_-]{8,64}$/', $envelope[$field])) {
                throw new InvalidArgumentException('Encrypted document key identifier is invalid.');
            }
        }
        self::validateBase64Url($envelope['nonce'] ?? null, 12, 'nonce');
        self::validateBase64Url($envelope['wrap_salt'] ?? null, 32, 'wrapping salt');
        self::validateBase64Url($envelope['wrap_nonce'] ?? null, 12, 'wrapping nonce');
        self::validateBase64Url($envelope['wrapped_dek'] ?? null, 48, 'wrapped data key');

        if ($ciphertextBytes < 16 || $ciphertextBytes > self::MAX_CIPHERTEXT_BYTES) {
            throw new InvalidArgumentException('Encrypted document ciphertext size is invalid.');
        }

        return [
            'version' => 1,
            'domain' => 'documents',
            'suite' => 'HKDF-SHA-256+A256GCM',
            'object_id' => $envelope['object_id'],
            'role' => $envelope['role'],
            'domain_epoch' => $envelope['domain_epoch'],
            'root_key_id' => $envelope['root_key_id'],
            'dek_id' => $envelope['dek_id'],
            'nonce' => $envelope['nonce'],
            'wrap_salt' => $envelope['wrap_salt'],
            'wrap_nonce' => $envelope['wrap_nonce'],
            'wrapped_dek' => $envelope['wrapped_dek'],
        ];
    }

    private static function validateBase64Url(mixed $value, int $bytes, string $label): void
    {
        if (!is_string($value) || !preg_match('/^[A-Za-z0-9_-]+$/', $value)) {
            throw new InvalidArgumentException('Encrypted document ' . $label . ' encoding is invalid.');
        }
        $decoded = base64_decode(strtr($value, '-_', '+/') . str_repeat('=', (4 - strlen($value) % 4) % 4), true);
        $canonical = is_string($decoded)
            ? rtrim(strtr(base64_encode($decoded), '+/', '-_'), '=')
            : '';
        if (!is_string($decoded) || strlen($decoded) !== $bytes || !hash_equals($canonical, $value)) {
            throw new InvalidArgumentException('Encrypted document ' . $label . ' encoding or length is invalid.');
        }
    }
}
