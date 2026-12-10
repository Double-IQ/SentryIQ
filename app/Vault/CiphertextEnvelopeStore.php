<?php

declare(strict_types=1);

namespace SentryIQ\Vault;

use RuntimeException;

final class CiphertextEnvelopeStore
{
    public const MAX_ENVELOPE_BYTES = 32 * 1024 * 1024;

    private readonly string $dataDirectory;

    public function __construct(string $dataDirectory)
    {
        $real = realpath($dataDirectory);
        if ($real === false || !is_dir($real) || is_link($dataDirectory)
            || (((fileperms($real) ?: 0) & 0077) !== 0)) {
            throw new RuntimeException('Vault storage directory is not private.');
        }
        $this->dataDirectory = rtrim($real, DIRECTORY_SEPARATOR);
    }

    public function read(): array
    {
        return $this->withLock(LOCK_SH, function (): array {
            [$envelope, $raw] = $this->readCurrent();
            return ['envelope' => $envelope, 'revision' => hash('sha256', $raw)];
        });
    }

    public function replace(array $candidate, string $expectedRevision): array
    {
        if (!preg_match('/^[a-f0-9]{64}$/D', $expectedRevision)) {
            throw new RuntimeException('Invalid expected revision.');
        }
        self::validateEnvelope($candidate);
        return $this->withLock(LOCK_EX, function () use ($candidate, $expectedRevision): array {
            [$current, $raw] = $this->readCurrent();
            $revision = hash('sha256', $raw);
            if (!hash_equals($revision, $expectedRevision)) {
                throw new RuntimeException('revision_conflict');
            }
            foreach (['key_wrap', 'recovery_wrap'] as $wrapper) {
                if (($candidate[$wrapper] ?? null) !== ($current[$wrapper] ?? null)) {
                    throw new RuntimeException('Key wrappers cannot be changed by this endpoint.');
                }
            }
            $encoded = json_encode($candidate, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
            if (strlen($encoded) > self::MAX_ENVELOPE_BYTES) {
                throw new RuntimeException('Envelope exceeds storage limit.');
            }
            $path = $this->dataDirectory . '/passwords.enc';
            $tmp = $this->dataDirectory . '/.passwords.enc.tmp-' . bin2hex(random_bytes(12));
            $handle = @fopen($tmp, 'xb');
            if (!is_resource($handle)) throw new RuntimeException('Unable to create private Vault replacement.');
            $ok = false;
            try {
                if (!@chmod($tmp, 0600)) throw new RuntimeException('Unable to secure Vault replacement.');
                $written = 0;
                $length = strlen($encoded);
                while ($written < $length) {
                    $count = fwrite($handle, substr($encoded, $written));
                    if (!is_int($count) || $count <= 0) throw new RuntimeException('Vault replacement write failed.');
                    $written += $count;
                }
                if (!fflush($handle)) throw new RuntimeException('Vault replacement flush failed.');
                if (function_exists('fsync') && !@fsync($handle)) throw new RuntimeException('Vault replacement sync failed.');
                $ok = true;
            } finally {
                fclose($handle);
                if (!$ok) @unlink($tmp);
            }
            if (is_link($path) || !@rename($tmp, $path)) {
                @unlink($tmp);
                throw new RuntimeException('Atomic Vault replacement failed.');
            }
            @chmod($path, 0600);
            return ['revision' => hash('sha256', $encoded)];
        });
    }

    public static function validateEnvelope(array $envelope): void
    {
        $required = ['version', 'kdf', 'key_wrap', 'cipher', 'aad', 'nonce', 'tag', 'ciphertext'];
        $allowed = array_merge($required, ['recovery_wrap']);
        $keys = array_keys($envelope);
        sort($keys);
        $expected = $allowed;
        sort($expected);
        $requiredSorted = $required;
        sort($requiredSorted);
        if ($keys !== $expected && $keys !== $requiredSorted) {
            throw new RuntimeException('Vault envelope fields are invalid.');
        }
        if (($envelope['version'] ?? null) !== 3 || !is_array($envelope['kdf'] ?? null)
            || !is_array($envelope['cipher'] ?? null) || !is_array($envelope['key_wrap'] ?? null)) {
            throw new RuntimeException('Vault envelope version or structure is invalid.');
        }
        $kdf = $envelope['kdf'];
        $kdfKeys = array_keys($kdf); sort($kdfKeys);
        if ($kdfKeys !== ['memlimit', 'name', 'opslimit', 'salt']
            || ($kdf['name'] ?? null) !== 'argon2id13'
            || !is_int($kdf['opslimit'] ?? null) || $kdf['opslimit'] < 2 || $kdf['opslimit'] > 10
            || !is_int($kdf['memlimit'] ?? null) || $kdf['memlimit'] < 19 * 1024 * 1024 || $kdf['memlimit'] > 64 * 1024 * 1024) {
            throw new RuntimeException('Vault KDF metadata is invalid.');
        }
        self::decode($kdf['salt'], 16);
        if ($envelope['cipher'] !== ['name' => 'aes-256-gcm', 'nonce_bytes' => 12, 'tag_bytes' => 16]) {
            throw new RuntimeException('Vault cipher metadata is invalid.');
        }
        $aad = json_encode(['version' => 3, 'kdf' => $kdf, 'cipher' => $envelope['cipher']], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
        if (!hash_equals($aad, self::decode($envelope['aad'], null))) {
            throw new RuntimeException('Vault AAD does not match metadata.');
        }
        self::decode($envelope['nonce'], 12);
        self::decode($envelope['tag'], 16);
        $ciphertext = self::decode($envelope['ciphertext'], null);
        if ($ciphertext === '' || strlen($ciphertext) > self::MAX_ENVELOPE_BYTES) {
            throw new RuntimeException('Vault ciphertext length is invalid.');
        }
        self::validateWrap($envelope['key_wrap'], false);
        if (array_key_exists('recovery_wrap', $envelope)) self::validateWrap($envelope['recovery_wrap'], true);
    }

    private static function validateWrap(array $wrap, bool $recovery): void
    {
        $required = $recovery ? ['version', 'cipher', 'kdf', 'aad', 'nonce', 'tag', 'ciphertext'] : ['version', 'cipher', 'aad', 'nonce', 'tag', 'ciphertext'];
        $keys = array_keys($wrap); sort($keys); $sorted = $required; sort($sorted);
        if ($keys !== $sorted || ($wrap['version'] ?? null) !== 1 || ($wrap['cipher'] ?? null) !== 'aes-256-gcm') {
            throw new RuntimeException('Vault key wrapper structure is invalid.');
        }
        if ($recovery) {
            $kdf = $wrap['kdf'] ?? null;
            if (!is_array($kdf)) throw new RuntimeException('Recovery wrapper KDF is invalid.');
            $kdfKeys = array_keys($kdf); sort($kdfKeys);
            if ($kdfKeys !== ['memlimit', 'name', 'opslimit', 'salt'] || ($kdf['name'] ?? null) !== 'argon2id13'
                || !is_int($kdf['opslimit'] ?? null) || $kdf['opslimit'] < 2 || $kdf['opslimit'] > 10
                || !is_int($kdf['memlimit'] ?? null) || $kdf['memlimit'] < 19 * 1024 * 1024 || $kdf['memlimit'] > 64 * 1024 * 1024) {
                throw new RuntimeException('Recovery wrapper KDF is invalid.');
            }
            self::decode((string)($kdf['salt'] ?? ''), 16);
            $expectedAad = 'SentryIQ VMK recovery wrap v1';
        } else {
            $expectedAad = 'SentryIQ VMK password wrap v1';
        }
        if (!hash_equals($expectedAad, self::decode($wrap['aad'] ?? null, null))) {
            throw new RuntimeException('Vault wrapper AAD is invalid.');
        }
        self::decode($wrap['nonce'] ?? null, 12);
        self::decode($wrap['tag'] ?? null, 16);
        if (strlen(self::decode($wrap['ciphertext'] ?? null, null)) !== 32) {
            throw new RuntimeException('Vault wrapper ciphertext length is invalid.');
        }
    }

    private static function decode(mixed $value, ?int $length): string
    {
        if (!is_string($value) || $value === '') throw new RuntimeException('Vault Base64 field is missing.');
        $decoded = base64_decode($value, true);
        if (!is_string($decoded) || base64_encode($decoded) !== $value
            || ($length !== null && strlen($decoded) !== $length)) {
            throw new RuntimeException('Vault Base64 field is invalid.');
        }
        return $decoded;
    }

    private function readCurrent(): array
    {
        $path = $this->dataDirectory . '/passwords.enc';
        clearstatcache(true, $path);
        if (is_link($path) || !is_file($path)) throw new RuntimeException('Vault envelope is unavailable.');
        $handle = @fopen($path, 'rb');
        if (!is_resource($handle)) throw new RuntimeException('Unable to open Vault envelope.');
        try {
            $opened = fstat($handle); $linked = @lstat($path);
            if (!is_array($opened) || !is_array($linked) || (($linked['mode'] & 0170000) !== 0100000)
                || $opened['dev'] !== $linked['dev'] || $opened['ino'] !== $linked['ino']
                || (((int)$opened['mode'] & 0077) !== 0) || (int)$opened['size'] <= 0
                || (int)$opened['size'] > self::MAX_ENVELOPE_BYTES) {
                throw new RuntimeException('Vault envelope filesystem metadata is unsafe.');
            }
            $raw = stream_get_contents($handle, self::MAX_ENVELOPE_BYTES + 1);
        } finally { fclose($handle); }
        if (!is_string($raw) || $raw === '' || strlen($raw) > self::MAX_ENVELOPE_BYTES) throw new RuntimeException('Vault envelope size is invalid.');
        $decoded = json_decode($raw, true, 16, JSON_THROW_ON_ERROR);
        if (!is_array($decoded)) throw new RuntimeException('Vault envelope is not an object.');
        self::validateEnvelope($decoded);
        return [$decoded, $raw];
    }

    private function withLock(int $mode, callable $callback): mixed
    {
        $path = $this->dataDirectory . '/.vault-envelope.lock';
        if (is_link($path)) throw new RuntimeException('Vault lock path is unsafe.');
        $handle = @fopen($path, 'c+b');
        if (!is_resource($handle)) throw new RuntimeException('Unable to open Vault lock.');
        try {
            @chmod($path, 0600);
            $opened = fstat($handle); $linked = @lstat($path);
            if (!is_array($opened) || !is_array($linked) || (($linked['mode'] & 0170000) !== 0100000)
                || $opened['dev'] !== $linked['dev'] || $opened['ino'] !== $linked['ino']
                || (((int)$linked['mode'] & 0077) !== 0) || !flock($handle, $mode)) {
                throw new RuntimeException('Vault lock validation failed.');
            }
            return $callback();
        } finally {
            @flock($handle, LOCK_UN);
            fclose($handle);
        }
    }
}
