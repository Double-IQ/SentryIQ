<?php

declare(strict_types=1);

namespace SentryIQ\Auth;

final class PasskeyRegistry
{
    public const MAX_FILE_BYTES = 524288;
    public const MAX_CREDENTIALS = 50;

    public static function readFile(string $path): array
    {
        if ($path === '' || !str_starts_with($path, '/')) throw new \InvalidArgumentException('Passkey registry path is invalid.');
        if (is_link($path)) throw new \RuntimeException('Passkey registry path must not be a symbolic link.');
        if (!file_exists($path)) return [];
        $handle = @fopen($path, 'rb');
        if ($handle === false) throw new \RuntimeException('Passkey registry could not be opened safely.');
        try {
            $opened = fstat($handle);
            $linked = @lstat($path);
            if (!is_array($opened) || !is_array($linked)
                || (($opened['mode'] & 0170000) !== 0100000)
                || (($linked['mode'] & 0170000) !== 0100000)
                || $opened['dev'] !== $linked['dev'] || $opened['ino'] !== $linked['ino']
                || (($opened['mode'] & 0077) !== 0) || (($linked['mode'] & 0077) !== 0)
                || !is_int($opened['size']) || $opened['size'] < 1 || $opened['size'] > self::MAX_FILE_BYTES) {
                throw new \RuntimeException('Passkey registry permissions, type, or size are invalid.');
            }
            $raw = stream_get_contents($handle, self::MAX_FILE_BYTES + 1);
            if (!is_string($raw) || strlen($raw) !== $opened['size'] || strlen($raw) > self::MAX_FILE_BYTES) {
                throw new \RuntimeException('Passkey registry could not be read safely.');
            }
            return self::decode($raw);
        } finally {
            fclose($handle);
        }
    }

    public static function boundedString(array $fields, string $key, int $maxBytes): string|false
    {
        $value = $fields[$key] ?? null;
        if (!is_string($value) || $maxBytes < 1 || strlen($value) > $maxBytes) return false;
        return $value;
    }

    public static function acquireLock(string $path)
    {
        if ($path === '' || !str_starts_with($path, '/') || is_link($path)) {
            throw new \RuntimeException('Passkey registry lock path is invalid.');
        }
        $handle = @fopen($path, 'c');
        if ($handle === false) throw new \RuntimeException('Unable to open passkey registry lock.');
        try {
            $opened = fstat($handle);
            $linked = @lstat($path);
            if (!is_array($opened) || !is_array($linked)
                || (($opened['mode'] & 0170000) !== 0100000)
                || (($linked['mode'] & 0170000) !== 0100000)
                || $opened['dev'] !== $linked['dev'] || $opened['ino'] !== $linked['ino']) {
                throw new \RuntimeException('Passkey registry lock path changed unexpectedly.');
            }
            if (!@chmod($path, 0600)) {
                throw new \RuntimeException('Unable to secure passkey registry lock permissions.');
            }
            $secured = fstat($handle);
            $relinked = @lstat($path);
            if (!is_array($secured) || !is_array($relinked)
                || (($secured['mode'] & 0170000) !== 0100000)
                || (($relinked['mode'] & 0170000) !== 0100000)
                || $secured['dev'] !== $opened['dev'] || $secured['ino'] !== $opened['ino']
                || $relinked['dev'] !== $opened['dev'] || $relinked['ino'] !== $opened['ino']
                || (($secured['mode'] & 0077) !== 0) || (($relinked['mode'] & 0077) !== 0)) {
                throw new \RuntimeException('Passkey registry lock failed identity or permission verification.');
            }
            if (!flock($handle, LOCK_EX)) {
                throw new \RuntimeException('Unable to lock passkey registry.');
            }
            return $handle;
        } catch (\Throwable $exception) {
            fclose($handle);
            throw $exception;
        }
    }

    public static function decode(string $raw): array
    {
        if ($raw === '' || strlen($raw) > self::MAX_FILE_BYTES) {
            throw new \RuntimeException('Passkey registry exceeds its size limit.');
        }
        try {
            $data = json_decode($raw, true, 32, JSON_THROW_ON_ERROR);
        } catch (\Throwable) {
            throw new \RuntimeException('Passkey registry is invalid.');
        }
        if (!is_array($data)) throw new \RuntimeException('Passkey registry is invalid.');
        return self::validate($data);
    }

    public static function assertRegistrationSalt(string|false $storedSalt, string $submittedSalt, bool $hasCredentials): void
    {
        if (strlen($submittedSalt) !== 32 || ($hasCredentials && ($storedSalt === false || strlen($storedSalt) !== 32))
            || ($storedSalt !== false && strlen($storedSalt) === 32 && !hash_equals($storedSalt, $submittedSalt))) {
            throw new \RuntimeException('Passkey registration salt is stale or inconsistent with the existing registry.');
        }
    }

    public static function validate(array $data): array
    {
        if (($data['version'] ?? null) !== 1 || !is_string($data['prf_salt'] ?? null)
            || !is_array($data['credentials'] ?? null)
            || count($data['credentials']) > self::MAX_CREDENTIALS
            || array_diff(array_keys($data), ['version', 'prf_salt', 'credentials']) !== []) {
            throw new \RuntimeException('Passkey registry schema or credential count is invalid.');
        }
        $salt = self::decodeBase64Url($data['prf_salt']);
        if ($salt === false || strlen($salt) !== 32) throw new \RuntimeException('Passkey registry PRF salt is invalid.');
        $seen = [];
        foreach ($data['credentials'] as $record) {
            if (!is_array($record) || array_diff(array_keys($record), ['credential_id', 'public_key', 'username', 'wrap', 'sign_count', 'created_at']) !== []
                || !is_string($record['credential_id'] ?? null) || !is_string($record['public_key'] ?? null)
                || !is_string($record['username'] ?? null) || !is_array($record['wrap'] ?? null)
                || !is_int($record['sign_count'] ?? null) || !is_int($record['created_at'] ?? null)) {
                throw new \RuntimeException('Passkey registry credential entry is invalid.');
            }
            $id = $record['credential_id'];
            $key = self::decodeBase64Url($record['public_key']);
            $rawId = self::decodeBase64Url($id);
            $publicKeyHandle = $key === false ? false : @openssl_pkey_get_public($key);
            $publicKeyDetails = $publicKeyHandle === false ? false : @openssl_pkey_get_details($publicKeyHandle);
            if ($rawId === false || strlen($rawId) < 16 || strlen($rawId) > 1024
                || $key === false || strlen($key) > 4096 || $record['username'] === '' || strlen($record['username']) > 256
                || preg_match('/[\\x00-\\x1F\\x7F]/', $record['username'])
                || !is_array($publicKeyDetails) || ($publicKeyDetails['type'] ?? null) !== OPENSSL_KEYTYPE_EC
                || ($publicKeyDetails['ec']['curve_name'] ?? '') !== 'prime256v1'
                || $record['sign_count'] < 0 || $record['created_at'] < 1
                || isset($seen[$id])) {
                throw new \RuntimeException('Passkey registry credential values are invalid.');
            }
            $seen[$id] = true;
            $nonce = self::decodeBase64Url((string)($record['wrap']['nonce'] ?? ''));
            $tag = self::decodeBase64Url((string)($record['wrap']['tag'] ?? ''));
            $ciphertext = self::decodeBase64Url((string)($record['wrap']['ciphertext'] ?? ''));
            if (array_diff(array_keys($record['wrap']), ['nonce', 'tag', 'ciphertext']) !== []
                || $nonce === false || strlen($nonce) !== 12
                || $tag === false || strlen($tag) !== 16
                || $ciphertext === false || strlen($ciphertext) !== 32) {
                throw new \RuntimeException('Passkey registry key envelope is invalid.');
            }
        }
        return $data;
    }

    private static function decodeBase64Url(string $value): string|false
    {
        if ($value === '' || !preg_match('/^[A-Za-z0-9_-]+$/', $value)) return false;
        $encoded = $value;
        $padding = strlen($value) % 4;
        if ($padding !== 0) $value .= str_repeat('=', 4 - $padding);
        $decoded = base64_decode(strtr($value, '-_', '+/'), true);
        if (!is_string($decoded)) return false;
        $canonical = rtrim(strtr(base64_encode($decoded), '+/', '-_'), '=');
        return hash_equals($canonical, $encoded) ? $decoded : false;
    }
}
