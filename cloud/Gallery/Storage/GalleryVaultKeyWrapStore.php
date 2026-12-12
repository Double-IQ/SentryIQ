<?php

declare(strict_types=1);

namespace SentryIQCloud\Gallery\Storage;

use RuntimeException;
use Throwable;

final class GalleryVaultKeyWrapStore
{
    private const AAD = 'SentryIQ Gallery root key VMK wrapper v1';
    private readonly string $path;
    private readonly string $directory;

    public function __construct(string $path)
    {
        if ($path === '' || !str_starts_with($path, '/') || is_link($path)) {
            throw new RuntimeException('Gallery Vault-key wrapper path is invalid.');
        }
        $directory = realpath(dirname($path));
        $documentRoot = isset($_SERVER['DOCUMENT_ROOT']) ? realpath((string)$_SERVER['DOCUMENT_ROOT']) : false;
        if ($directory === false || is_link(dirname($path)) || rtrim($directory, '/') !== rtrim(dirname($path), '/')
            || (is_string($documentRoot) && $documentRoot !== ''
                && ($directory === $documentRoot || str_starts_with($directory . DIRECTORY_SEPARATOR, rtrim($documentRoot, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR)))
            || (((fileperms($directory) ?: 0) & 0077) !== 0)) {
            throw new RuntimeException('Gallery Vault-key wrapper storage must be canonical and private.');
        }
        $this->path = $path;
        $this->directory = $directory;
    }

    public function read(): ?array
    {
        return $this->withLock(LOCK_SH, function (): ?array {
            if (is_link($this->path)) throw new RuntimeException('Gallery Vault-key wrapper file is unsafe.');
            if (!file_exists($this->path)) return null;
            if (!is_file($this->path)) throw new RuntimeException('Gallery Vault-key wrapper file is unsafe.');
            $handle = @fopen($this->path, 'rb');
            if (!is_resource($handle)) throw new RuntimeException('Gallery Vault-key wrapper is unavailable.');
            try {
                $opened = fstat($handle);
                $linked = @lstat($this->path);
                if (!is_array($opened) || !is_array($linked)
                    || (($linked['mode'] & 0170000) !== 0100000)
                    || $opened['dev'] !== $linked['dev'] || $opened['ino'] !== $linked['ino']
                    || (((int)$opened['mode'] & 0077) !== 0)
                    || (int)$opened['size'] < 1 || (int)$opened['size'] > 8192) {
                    throw new RuntimeException('Gallery Vault-key wrapper file metadata is unsafe.');
                }
                $raw = stream_get_contents($handle, 8193);
            } finally { fclose($handle); }
            if (!is_string($raw) || strlen($raw) > 8192) throw new RuntimeException('Gallery Vault-key wrapper size is invalid.');
            $envelope = json_decode($raw, true, 8, JSON_THROW_ON_ERROR);
            if (!is_array($envelope)) throw new RuntimeException('Gallery Vault-key wrapper JSON is invalid.');
            return self::validate($envelope);
        });
    }

    public function write(array $envelope): void
    {
        $validated = self::validate($envelope);
        $encoded = json_encode($validated, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
        $this->withLock(LOCK_EX, function () use ($encoded): void {
            if (is_link($this->path)) throw new RuntimeException('Gallery Vault-key wrapper path is unsafe.');
            $temporary = $this->directory . '/.gallery-vault-wrap-' . bin2hex(random_bytes(12));
            $handle = @fopen($temporary, 'xb');
            if (!is_resource($handle)) throw new RuntimeException('Unable to create Gallery Vault-key wrapper replacement.');
            $ok = false;
            try {
                if (!@chmod($temporary, 0600)) throw new RuntimeException('Unable to secure Gallery Vault-key wrapper replacement.');
                $length = strlen($encoded);
                $written = 0;
                while ($written < $length) {
                    $count = fwrite($handle, substr($encoded, $written));
                    if (!is_int($count) || $count <= 0) throw new RuntimeException('Gallery Vault-key wrapper write failed.');
                    $written += $count;
                }
                if (!fflush($handle)) throw new RuntimeException('Gallery Vault-key wrapper flush failed.');
                if (function_exists('fsync') && !@fsync($handle)) throw new RuntimeException('Gallery Vault-key wrapper sync failed.');
                $ok = true;
            } finally {
                fclose($handle);
                if (!$ok) @unlink($temporary);
            }
            if (!$ok || !@rename($temporary, $this->path)) {
                @unlink($temporary);
                throw new RuntimeException('Gallery Vault-key wrapper commit failed.');
            }
            @chmod($this->path, 0600);
        });
    }

    public static function validate(array $envelope): array
    {
        $keys = array_keys($envelope);
        sort($keys);
        if ($keys !== ['aad', 'algorithm', 'ciphertext', 'iv', 'version']
            || ($envelope['version'] ?? null) !== 1
            || ($envelope['algorithm'] ?? null) !== 'A256GCM'
            || ($envelope['aad'] ?? null) !== self::AAD) {
            throw new RuntimeException('Gallery Vault-key wrapper fields or suite are invalid.');
        }
        self::validateBase64Url($envelope['iv'], 12);
        self::validateBase64Url($envelope['ciphertext'], 48);
        return [
            'version' => 1,
            'algorithm' => 'A256GCM',
            'aad' => self::AAD,
            'iv' => $envelope['iv'],
            'ciphertext' => $envelope['ciphertext'],
        ];
    }

    private static function validateBase64Url(mixed $value, int $length): void
    {
        if (!is_string($value) || !preg_match('/^[A-Za-z0-9_-]+$/', $value)) {
            throw new RuntimeException('Gallery Vault-key wrapper encoding is invalid.');
        }
        $decoded = base64_decode(strtr($value, '-_', '+/') . str_repeat('=', (4 - strlen($value) % 4) % 4), true);
        $canonical = is_string($decoded) ? rtrim(strtr(base64_encode($decoded), '+/', '-_'), '=') : '';
        if (!is_string($decoded) || strlen($decoded) !== $length || !hash_equals($canonical, $value)) {
            throw new RuntimeException('Gallery Vault-key wrapper encoding or length is invalid.');
        }
    }

    private function withLock(int $operation, callable $callback): mixed
    {
        $lockPath = $this->path . '.lock';
        if (is_link($lockPath)) throw new RuntimeException('Gallery Vault-key wrapper lock is unsafe.');
        $handle = @fopen($lockPath, 'c+b');
        if (!is_resource($handle)) throw new RuntimeException('Unable to open Gallery Vault-key wrapper lock.');
        try {
            @chmod($lockPath, 0600);
            $opened = fstat($handle);
            $linked = @lstat($lockPath);
            if (!is_array($opened) || !is_array($linked)
                || (($linked['mode'] & 0170000) !== 0100000)
                || $opened['dev'] !== $linked['dev'] || $opened['ino'] !== $linked['ino']
                || (((int)$linked['mode'] & 0077) !== 0) || !flock($handle, $operation)) {
                throw new RuntimeException('Gallery Vault-key wrapper lock validation failed.');
            }
            return $callback();
        } finally {
            @flock($handle, LOCK_UN);
            fclose($handle);
        }
    }
}
