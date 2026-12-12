<?php
/**
 * SentryIQ - Vault Security Engine
 *
 * Fresh-install vault format only. Legacy vault migration is intentionally not
 * supported by this release.
 */

declare(strict_types=1);

require_once __DIR__ . '/VaultKdfPolicy.php';

$configFile = __DIR__ . '/sentryiq_config.php';
$config = is_file($configFile) ? require $configFile : [];
if (!is_array($config)) {
    throw new RuntimeException('Invalid SentryIQ secure configuration.');
}

$configuredDataDir = trim((string)($config['data_dir'] ?? ''));
if ($configuredDataDir === '' || !str_starts_with($configuredDataDir, '/')) {
    throw new RuntimeException('SentryIQ secure data directory is not configured.');
}

if (!defined('SENTRYIQ_DATA_DIR')) {
    define('SENTRYIQ_DATA_DIR', rtrim($configuredDataDir, '/'));
}
define('DATA_FILE', SENTRYIQ_DATA_DIR . '/passwords.enc');
define('LOG_FILE', SENTRYIQ_DATA_DIR . '/security_audit.log');
define('DIAGNOSTIC_LOG_FILE', SENTRYIQ_DATA_DIR . '/diagnostic.log');
define('TWO_FA_EMAIL', trim((string)($config['two_fa_email'] ?? '')));
define('TWO_FA_TOKEN_LIFETIME', 300);
define('SENTRYIQ_VAULT_VERSION', 3);
define('SENTRYIQ_KEY_WRAP_VERSION', 1);
define('SENTRYIQ_KDF_OPSLIMIT', 3);
define('SENTRYIQ_KDF_MEMLIMIT', 32 * 1024 * 1024);
define('SENTRYIQ_GCM_NONCE_BYTES', 12);
define('SENTRYIQ_GCM_TAG_BYTES', 16);

function sentryiq_is_trusted_data_directory(?string $directory = null): bool
{
    $directory ??= SENTRYIQ_DATA_DIR;
    $directory = rtrim($directory, '/');

    if ($directory === '' || !str_starts_with($directory, '/')) {
        throw new RuntimeException('trusted_directory:invalid_path');
    }
    if (!is_dir($directory)) {
        throw new RuntimeException('trusted_directory:not_directory');
    }
    if (is_link($directory)) {
        throw new RuntimeException('trusted_directory:is_symlink');
    }

    $real = realpath($directory);
    if ($real === false) {
        throw new RuntimeException('trusted_directory:realpath_failed');
    }
    if (rtrim($real, '/') !== $directory) {
        throw new RuntimeException('trusted_directory:realpath_mismatch');
    }
    if (function_exists('sentryiq_path_is_outside_document_root')
        && !sentryiq_path_is_outside_document_root($directory)) {
        throw new RuntimeException('trusted_directory:inside_document_root');
    }

    $perms = @fileperms($directory);
    if ($perms === false) {
        throw new RuntimeException('trusted_directory:fileperms_failed');
    }
    if (($perms & 0077) !== 0) {
        throw new RuntimeException('trusted_directory:permissions_not_private');
    }

    if (!is_writable($directory)) {
        throw new RuntimeException('trusted_directory:not_writable');
    }

    return true;
}

function ensure_sentryiq_data_directory(): bool
{
    return sentryiq_is_trusted_data_directory();
}

function get_visitor_ip(): string
{
    $ip = $_SERVER['REMOTE_ADDR'] ?? '';
    return filter_var(trim($ip), FILTER_VALIDATE_IP) ?: '0.0.0.0';
}

function sentryiq_with_security_log_lock(int $operation, callable $callback): mixed
{
    $lockPath = LOG_FILE . '.lock';
    if (is_link($lockPath)) throw new RuntimeException('Security log lock is a symbolic link.');
    $lock = @fopen($lockPath, 'c');
    if ($lock === false) throw new RuntimeException('Unable to open security log lock.');
    try {
        $opened = fstat($lock);
        $linked = @lstat($lockPath);
        if (!is_array($opened) || !is_array($linked)
            || (($linked['mode'] & 0170000) !== 0100000)
            || $opened['dev'] !== $linked['dev']
            || $opened['ino'] !== $linked['ino']) {
            throw new RuntimeException('Security log lock path changed unexpectedly.');
        }
        @chmod($lockPath, 0600);
        if (!flock($lock, $operation)) throw new RuntimeException('Unable to lock security log.');
        return $callback();
    } finally {
        @flock($lock, LOCK_UN);
        fclose($lock);
    }
}

function sentryiq_rotate_security_log_unlocked(): void
{
    if (is_link(LOG_FILE)) throw new RuntimeException('Security log must not be a symbolic link.');
    if (!is_file(LOG_FILE) || (int)@filesize(LOG_FILE) <= 5 * 1024 * 1024) return;

    for ($index = 3; $index >= 1; $index--) {
        $source = $index === 1 ? LOG_FILE : LOG_FILE . '.' . ($index - 1);
        $target = LOG_FILE . '.' . $index;
        if (is_link($source) || is_link($target)) {
            throw new RuntimeException('Security log rotation encountered a symbolic link.');
        }
        if (is_file($target) && !@unlink($target)) {
            throw new RuntimeException('Unable to prune rotated security log.');
        }
        if (is_file($source)) {
            if (!@rename($source, $target)) throw new RuntimeException('Unable to rotate security log.');
            @chmod($target, 0600);
        }
    }
}

function log_security_event(string $eventType, string $ipAddress, ?string $username = null, array $context = []): void
{
    try {
        if (!ensure_sentryiq_data_directory()) return;
        $event = [
            'timestamp' => date('c'),
            'event' => substr($eventType, 0, 128),
            'username' => substr($username ?? (string)($_SESSION['app_username'] ?? 'unknown'), 0, 128),
            'ip' => substr($ipAddress, 0, 128),
            'user_agent' => substr((string)($_SERVER['HTTP_USER_AGENT'] ?? 'unknown'), 0, 512),
            'context' => $context,
        ];
        $line = json_encode($event, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR);
        if (strlen($line) > 16384) {
            $event['context'] = ['truncated' => true];
            $line = json_encode($event, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR);
        }
        $line .= PHP_EOL;

        sentryiq_with_security_log_lock(LOCK_EX, static function () use ($line): void {
            sentryiq_rotate_security_log_unlocked();
            if (is_link(LOG_FILE)) throw new RuntimeException('Security log must not be a symbolic link.');
            $handle = @fopen(LOG_FILE, 'ab');
            if ($handle === false) throw new RuntimeException('Unable to open security log.');
            try {
                $opened = fstat($handle);
                $linked = @lstat(LOG_FILE);
                if (!is_array($opened) || !is_array($linked)
                    || (($linked['mode'] & 0170000) !== 0100000)
                    || $opened['dev'] !== $linked['dev']
                    || $opened['ino'] !== $linked['ino']) {
                    throw new RuntimeException('Security log path changed unexpectedly.');
                }
                @chmod(LOG_FILE, 0600);
                $written = fwrite($handle, $line);
                if (!is_int($written) || $written !== strlen($line) || !fflush($handle)) {
                    throw new RuntimeException('Unable to append security log event.');
                }
                if (function_exists('fsync')) @fsync($handle);
            } finally {
                fclose($handle);
            }
        });
    } catch (Throwable) {
        // Logging must not turn a failed or successful authentication attempt
        // into an unhandled application error. Storage remains fail-closed.
        return;
    }
}

function read_security_log(): array
{
    try {
        return sentryiq_with_security_log_lock(LOCK_SH, static function (): array {
            if (is_link(LOG_FILE)) throw new RuntimeException('Security log must not be a symbolic link.');
            if (!is_file(LOG_FILE)) return [];
            $handle = @fopen(LOG_FILE, 'rb');
            if ($handle === false) return [];
            try {
                $opened = fstat($handle);
                $linked = @lstat(LOG_FILE);
                if (!is_array($opened) || !is_array($linked)
                    || (($linked['mode'] & 0170000) !== 0100000)
                    || $opened['dev'] !== $linked['dev']
                    || $opened['ino'] !== $linked['ino']
                    || (((int)($opened['mode'] ?? 0) & 0077) !== 0)) {
                    throw new RuntimeException('Security log failed filesystem validation.');
                }
                $size = (int)($opened['size'] ?? 0);
                $maxRead = 5 * 1024 * 1024;
                if ($size > $maxRead) {
                    if (fseek($handle, -$maxRead, SEEK_END) !== 0) return [];
                    $discardPartialLine = true;
                } else {
                    rewind($handle);
                    $discardPartialLine = false;
                }
                $raw = stream_get_contents($handle, $maxRead + 1);
            } finally {
                fclose($handle);
            }
            if (!is_string($raw) || $raw === '') return [];
            $lines = explode("\n", $raw);
            if ($discardPartialLine) array_shift($lines);
            // Drop the trailing delimiter row before applying the event cap.
            $lines = array_values(array_filter($lines, static fn(string $line): bool => $line !== ''));
            $lines = array_slice($lines, -1000);
            $events = [];
            foreach (array_reverse($lines) as $line) {
                if ($line === '') continue;
                try {
                    $decoded = json_decode($line, true, 16, JSON_THROW_ON_ERROR);
                } catch (Throwable) {
                    continue;
                }
                if (!is_array($decoded)
                    || !is_string($decoded['timestamp'] ?? null)
                    || !is_string($decoded['event'] ?? null)
                    || trim($decoded['event']) === ''
                    || !array_key_exists('username', $decoded)
                    || !array_key_exists('ip', $decoded)
                    || !array_key_exists('user_agent', $decoded)) {
                    continue;
                }
                $events[] = $decoded;
            }
            return $events;
        });
    } catch (Throwable) {
        return [];
    }
}

function vault_validate_url(string $url): string|false
{
    $url = trim($url);
    if ($url === '') return '';
    if (!filter_var($url, FILTER_VALIDATE_URL)) return false;

    $parts = parse_url($url);
    if (!is_array($parts) || strtolower((string)($parts['scheme'] ?? '')) !== 'https') return false;
    if (empty($parts['host'])) return false;
    if (isset($parts['user']) || isset($parts['pass'])) return false;

    return $url;
}

function normalize_vault_records(array $records): array
{
    $normalized = [];

    foreach ($records as $record) {
        if (!is_array($record)) continue;

        if (($record['type'] ?? '') === 'system_config') {
            $categories = is_array($record['categories'] ?? null)
                ? array_values(array_unique(array_filter(
                    array_map(static fn($value): string => trim((string)$value), $record['categories']),
                    static fn(string $value): bool => $value !== ''
                )))
                : [];

            $folders = [];
            if (is_array($record['folders'] ?? null)) {
                foreach ($record['folders'] as $folderCategory => $folderList) {
                    if (!is_string($folderCategory) || !is_array($folderList)) continue;

                    $cleanFolders = array_values(array_unique(array_filter(
                        array_map(static fn($value): string => trim((string)$value), $folderList),
                        static fn(string $value): bool => $value !== ''
                    )));

                    if ($cleanFolders !== []) {
                        $folders[trim($folderCategory)] = $cleanFolders;
                    }
                }
            }

            $documentsRootSalt = trim((string)($record['documents_root_salt'] ?? ''));
            if (!preg_match('/^[A-Za-z0-9_-]{43}$/D', $documentsRootSalt)) $documentsRootSalt = '';
            $documentsRootKeyId = trim((string)($record['documents_root_key_id'] ?? ''));
            if (!preg_match('/^[A-Za-z0-9_-]{8,64}$/D', $documentsRootKeyId)) $documentsRootKeyId = '';

            $normalized[] = [
                'id' => 'sys_config_node',
                'type' => 'system_config',
                'app_username' => trim((string)($record['app_username'] ?? '')),
                '2fa_email' => trim((string)($record['2fa_email'] ?? '')),
                'documents_root_salt' => $documentsRootSalt,
                'documents_root_key_id' => $documentsRootKeyId,
                'imap_password' => (string)($record['imap_password'] ?? ''),
                'categories' => $categories,
                'folders' => $folders,
            ];
            continue;
        }

        if (!array_key_exists('label', $record)) continue;
        $id = isset($record['id']) && is_scalar($record['id']) ? trim((string)$record['id']) : '';
        if ($id === '') $id = bin2hex(random_bytes(16));

        $url = vault_validate_url((string)($record['url'] ?? ''));
        if ($url === false) $url = '';

        $normalized[] = [
            'id' => $id,
            'label' => trim((string)($record['label'] ?? '')),
            'category' => trim((string)($record['category'] ?? '')),
            'folder' => trim((string)($record['folder'] ?? '')),
            'username' => trim((string)($record['username'] ?? '')),
            'password' => (string)($record['password'] ?? ''),
            'url' => $url,
            'notes' => trim((string)($record['notes'] ?? '')),
            'created_at' => $record['created_at'] ?? null,
            'updated_at' => $record['updated_at'] ?? null,
            'icon_type' => $record['icon_type'] ?? null,
            'icon_path' => $record['icon_path'] ?? null,
            'icon_source' => $record['icon_source'] ?? null,
            'icon_fetched_at' => $record['icon_fetched_at'] ?? null,
        ];
    }

    return array_values($normalized);
}

function vault_kdf_metadata(string $salt, int $opslimit = SENTRYIQ_KDF_OPSLIMIT, int $memlimit = SENTRYIQ_KDF_MEMLIMIT): array
{
    return [
        'name' => 'argon2id13',
        'opslimit' => $opslimit,
        'memlimit' => $memlimit,
        'salt' => base64_encode($salt),
    ];
}

function vault_derive_key(string $password, string $salt, int $opslimit, int $memlimit): string
{
    if (strlen($salt) !== SODIUM_CRYPTO_PWHASH_SALTBYTES) {
        throw new RuntimeException('Invalid vault KDF salt.');
    }
    \SentryIQ\Security\VaultKdfPolicy::assertValid($opslimit, $memlimit);

    $key = sodium_crypto_pwhash(
        32,
        $password,
        $salt,
        $opslimit,
        $memlimit,
        SODIUM_CRYPTO_PWHASH_ALG_ARGON2ID13
    );

    if (!is_string($key) || strlen($key) !== 32) {
        throw new RuntimeException('Vault key derivation failed.');
    }

    return $key;
}

function vault_build_aad(array $kdf): string
{
    $metadata = [
        'version' => SENTRYIQ_VAULT_VERSION,
        'kdf' => $kdf,
        'cipher' => [
            'name' => 'aes-256-gcm',
            'nonce_bytes' => SENTRYIQ_GCM_NONCE_BYTES,
            'tag_bytes' => SENTRYIQ_GCM_TAG_BYTES,
        ],
    ];

    return (string)json_encode($metadata, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
}

function vault_decode_base64(string $value, int $exactLength = 0): string|false
{
    $decoded = base64_decode($value, true);
    if ($decoded === false) return false;
    if ($exactLength > 0 && strlen($decoded) !== $exactLength) return false;
    return $decoded;
}

function vault_read_envelope(): array|false
{
    clearstatcache(true, DATA_FILE);

    try {
        ensure_sentryiq_data_directory();
    } catch (Throwable $exception) {
        throw new RuntimeException('vault_read_envelope:' . $exception->getMessage());
    }
    if (!is_file(DATA_FILE)) throw new RuntimeException('vault_read_envelope:data_file_missing');
    if (is_link(DATA_FILE)) throw new RuntimeException('vault_read_envelope:data_file_symlink');

    $raw = @file_get_contents(DATA_FILE);
    if (!is_string($raw) || $raw === '' || strlen($raw) > 32 * 1024 * 1024) {
        throw new RuntimeException('vault_read_envelope:raw_file_invalid');
    }

    try {
        $envelope = json_decode($raw, true, 16, JSON_THROW_ON_ERROR);
    } catch (Throwable $exception) {
        throw new RuntimeException('vault_read_envelope:json_decode_failed');
    }
    if (!is_array($envelope)) throw new RuntimeException('vault_read_envelope:envelope_not_array');
    if (($envelope['version'] ?? null) !== SENTRYIQ_VAULT_VERSION) throw new RuntimeException('vault_read_envelope:version_invalid');
    if (!isset($envelope['kdf']) || !is_array($envelope['kdf'])) throw new RuntimeException('vault_read_envelope:kdf_invalid');
    if (($envelope['kdf']['name'] ?? '') !== 'argon2id13') throw new RuntimeException('vault_read_envelope:kdf_name_invalid');
    if (!isset($envelope['cipher']) || !is_array($envelope['cipher'])) throw new RuntimeException('vault_read_envelope:cipher_invalid');
    if (($envelope['cipher']['name'] ?? '') !== 'aes-256-gcm') throw new RuntimeException('vault_read_envelope:cipher_name_invalid');
    if (($envelope['cipher']['nonce_bytes'] ?? null) !== SENTRYIQ_GCM_NONCE_BYTES) throw new RuntimeException('vault_read_envelope:nonce_bytes_invalid');
    if (($envelope['cipher']['tag_bytes'] ?? null) !== SENTRYIQ_GCM_TAG_BYTES) throw new RuntimeException('vault_read_envelope:tag_bytes_invalid');

    $salt = vault_decode_base64((string)($envelope['kdf']['salt'] ?? ''), SODIUM_CRYPTO_PWHASH_SALTBYTES);
    $nonce = vault_decode_base64((string)($envelope['nonce'] ?? ''), SENTRYIQ_GCM_NONCE_BYTES);
    $tag = vault_decode_base64((string)($envelope['tag'] ?? ''), SENTRYIQ_GCM_TAG_BYTES);
    $ciphertext = vault_decode_base64((string)($envelope['ciphertext'] ?? ''));
    $aadStored = vault_decode_base64((string)($envelope['aad'] ?? ''));

    if ($salt === false) throw new RuntimeException('vault_read_envelope:salt_invalid');
    if ($nonce === false) throw new RuntimeException('vault_read_envelope:nonce_invalid');
    if ($tag === false) throw new RuntimeException('vault_read_envelope:tag_invalid');
    if ($ciphertext === false) throw new RuntimeException('vault_read_envelope:ciphertext_invalid');
    if ($aadStored === false) throw new RuntimeException('vault_read_envelope:aad_invalid');

    $kdfName = (string)($envelope['kdf']['name'] ?? '');
    $rawOpslimit = $envelope['kdf']['opslimit'] ?? null;
    $rawMemlimit = $envelope['kdf']['memlimit'] ?? null;
    if ($kdfName !== 'argon2id13') throw new RuntimeException('vault_read_envelope:kdf_name_invalid_after_decode');
    if (!is_int($rawOpslimit) || !is_int($rawMemlimit)) {
        throw new RuntimeException('vault_read_envelope:kdf_parameters_invalid');
    }
    $opslimit = $rawOpslimit;
    $memlimit = $rawMemlimit;
    try {
        \SentryIQ\Security\VaultKdfPolicy::assertValid($opslimit, $memlimit);
    } catch (Throwable) {
        throw new RuntimeException('vault_read_envelope:kdf_parameters_outside_policy');
    }

    $kdf = [
        'name' => $kdfName,
        'opslimit' => $opslimit,
        'memlimit' => $memlimit,
        'salt' => base64_encode($salt),
    ];

    return [
        'envelope' => $envelope,
        'salt' => $salt,
        'kdf' => $kdf,
        'nonce' => $nonce,
        'tag' => $tag,
        'ciphertext' => $ciphertext,
        'aad' => $aadStored,
    ];
}

function vault_build_key_wrap_aad(): string
{
    return 'SentryIQ VMK password wrap v1';
}

function vault_wrap_vmk_with_password(string $vmk, string $password, array $kdf): array
{
    if (strlen($vmk) !== 32) throw new RuntimeException('Invalid Vault Master Key.');
    $salt = vault_decode_base64((string)($kdf['salt'] ?? ''), SODIUM_CRYPTO_PWHASH_SALTBYTES);
    if ($salt === false) throw new RuntimeException('Invalid Vault KDF salt.');
    $key = vault_derive_key($password, $salt, (int)$kdf['opslimit'], (int)$kdf['memlimit']);
    $aad = vault_build_key_wrap_aad();
    $nonce = random_bytes(SENTRYIQ_GCM_NONCE_BYTES);
    $tag = '';
    $ciphertext = openssl_encrypt($vmk, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $nonce, $tag, $aad, SENTRYIQ_GCM_TAG_BYTES);
    if ($ciphertext === false || strlen($tag) !== SENTRYIQ_GCM_TAG_BYTES) throw new RuntimeException('Unable to protect the Vault Master Key.');
    return ['version'=>SENTRYIQ_KEY_WRAP_VERSION,'cipher'=>'aes-256-gcm','aad'=>base64_encode($aad),'nonce'=>base64_encode($nonce),'tag'=>base64_encode($tag),'ciphertext'=>base64_encode($ciphertext)];
}

function vault_unwrap_vmk_with_password(array $envelope, string $password): string|false
{
    $kdf = $envelope['kdf'] ?? null;
    $wrap = $envelope['key_wrap'] ?? null;
    if (!is_array($kdf) || !is_array($wrap)) return false;
    if (($wrap['version'] ?? null) !== SENTRYIQ_KEY_WRAP_VERSION || ($wrap['cipher'] ?? '') !== 'aes-256-gcm') return false;
    $salt = vault_decode_base64((string)($kdf['salt'] ?? ''), SODIUM_CRYPTO_PWHASH_SALTBYTES);
    $nonce = vault_decode_base64((string)($wrap['nonce'] ?? ''), SENTRYIQ_GCM_NONCE_BYTES);
    $tag = vault_decode_base64((string)($wrap['tag'] ?? ''), SENTRYIQ_GCM_TAG_BYTES);
    $ciphertext = vault_decode_base64((string)($wrap['ciphertext'] ?? ''));
    $aad = vault_decode_base64((string)($wrap['aad'] ?? ''));
    if ($salt === false || $nonce === false || $tag === false || $ciphertext === false || $aad === false) return false;
    if (!hash_equals(vault_build_key_wrap_aad(), $aad)) return false;
    $key = vault_derive_key($password, $salt, (int)($kdf['opslimit'] ?? 0), (int)($kdf['memlimit'] ?? 0));
    $vmk = openssl_decrypt($ciphertext, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $nonce, $tag, $aad);
    return is_string($vmk) && strlen($vmk) === 32 ? $vmk : false;
}

function vault_build_recovery_aad(): string
{
    return 'SentryIQ VMK recovery wrap v1';
}

function vault_generate_recovery_key(): string
{
    return strtoupper(bin2hex(random_bytes(32)));
}

function vault_normalize_recovery_key(string $recoveryKey): string
{
    return strtoupper(preg_replace('/[^A-F0-9]/i', '', $recoveryKey) ?? '');
}

function vault_wrap_vmk_with_recovery_key(string $vmk, string $recoveryKey): array
{
    if (strlen($vmk) !== 32) throw new RuntimeException('Invalid Vault Master Key.');
    $recoveryKey = vault_normalize_recovery_key($recoveryKey);
    if (strlen($recoveryKey) !== 64) throw new RuntimeException('Invalid recovery key.');
    $salt = random_bytes(SODIUM_CRYPTO_PWHASH_SALTBYTES);
    $kdf = vault_kdf_metadata($salt, SENTRYIQ_KDF_OPSLIMIT, SENTRYIQ_KDF_MEMLIMIT);
    $key = vault_derive_key($recoveryKey, $salt, SENTRYIQ_KDF_OPSLIMIT, SENTRYIQ_KDF_MEMLIMIT);
    $aad = vault_build_recovery_aad();
    $nonce = random_bytes(SENTRYIQ_GCM_NONCE_BYTES);
    $tag = '';
    $ciphertext = openssl_encrypt($vmk, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $nonce, $tag, $aad, SENTRYIQ_GCM_TAG_BYTES);
    if ($ciphertext === false || strlen($tag) !== SENTRYIQ_GCM_TAG_BYTES) throw new RuntimeException('Unable to protect the Vault Master Key with recovery material.');
    return ['version'=>1,'cipher'=>'aes-256-gcm','kdf'=>$kdf,'aad'=>base64_encode($aad),'nonce'=>base64_encode($nonce),'tag'=>base64_encode($tag),'ciphertext'=>base64_encode($ciphertext)];
}

function vault_add_recovery_wrapper(string $vmk, string $recoveryKey): bool
{
    if (strlen($vmk) !== 32) return false;
    try {
        return vault_with_envelope_lock(static function () use ($vmk, $recoveryKey): bool {
            if (is_link(DATA_FILE) || !is_file(DATA_FILE)) return false;
            $parts = vault_read_envelope();
            $parts['envelope']['recovery_wrap'] = vault_wrap_vmk_with_recovery_key($vmk, $recoveryKey);
            return vault_atomic_replace_envelope_unlocked($parts['envelope']);
        });
    } catch (Throwable $exception) {
        error_log('SentryIQ recovery wrapper update failed: ' . $exception::class . ': ' . $exception->getMessage());
        return false;
    }
}

function vault_unwrap_vmk_with_recovery_key(array $envelope, string $recoveryKey): string|false
{
    $wrap = $envelope['recovery_wrap'] ?? null;
    if (!is_array($wrap)) return false;
    if (($wrap['version'] ?? null) !== 1 || ($wrap['cipher'] ?? '') !== 'aes-256-gcm') return false;
    $kdf = $wrap['kdf'] ?? null;
    if (!is_array($kdf)) return false;
    $recoveryKey = vault_normalize_recovery_key($recoveryKey);
    if (strlen($recoveryKey) !== 64) return false;
    $salt = vault_decode_base64((string)($kdf['salt'] ?? ''), SODIUM_CRYPTO_PWHASH_SALTBYTES);
    $nonce = vault_decode_base64((string)($wrap['nonce'] ?? ''), SENTRYIQ_GCM_NONCE_BYTES);
    $tag = vault_decode_base64((string)($wrap['tag'] ?? ''), SENTRYIQ_GCM_TAG_BYTES);
    $ciphertext = vault_decode_base64((string)($wrap['ciphertext'] ?? ''));
    $aad = vault_decode_base64((string)($wrap['aad'] ?? ''));
    if ($salt === false || $nonce === false || $tag === false || $ciphertext === false || $aad === false) return false;
    if (!hash_equals(vault_build_recovery_aad(), $aad)) return false;
    $key = vault_derive_key($recoveryKey, $salt, (int)($kdf['opslimit'] ?? 0), (int)($kdf['memlimit'] ?? 0));
    $vmk = openssl_decrypt($ciphertext, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $nonce, $tag, $aad);
    return is_string($vmk) && strlen($vmk) === 32 ? $vmk : false;
}

function vault_blob_aad(string $context): string
{
    $context = trim($context);
    if ($context === '' || strlen($context) > 255 || preg_match('/[\\x00-\\x1F\\x7F]/', $context)) {
        throw new RuntimeException('Invalid encrypted object context.');
    }
    return 'SentryIQ object v1:' . $context;
}

function vault_encrypt_blob(string $plaintext, string $context): string
{
    $key = $_SESSION['master_key'] ?? null;
    if (!is_string($key) || strlen($key) !== 32) throw new RuntimeException('Vault Master Key is unavailable.');
    if ($plaintext === '') throw new RuntimeException('Cannot encrypt an empty object.');

    $aad = vault_blob_aad($context);
    $nonce = random_bytes(SENTRYIQ_GCM_NONCE_BYTES);
    $tag = '';
    $ciphertext = openssl_encrypt($plaintext, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $nonce, $tag, $aad, SENTRYIQ_GCM_TAG_BYTES);
    if ($ciphertext === false || strlen($tag) !== SENTRYIQ_GCM_TAG_BYTES) throw new RuntimeException('Unable to encrypt the secure object.');

    return json_encode([
        'version' => 1,
        'cipher' => 'aes-256-gcm',
        'aad' => base64_encode($aad),
        'nonce' => base64_encode($nonce),
        'tag' => base64_encode($tag),
        'ciphertext' => base64_encode($ciphertext),
    ], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
}

function vault_encrypt_blob_with_key(string $plaintext, string $context, string $key): string
{
    if (strlen($key) !== 32) throw new RuntimeException('Invalid Vault Master Key.');
    if ($plaintext === '') throw new RuntimeException('Cannot encrypt an empty object.');

    $aad = vault_blob_aad($context);
    $nonce = random_bytes(SENTRYIQ_GCM_NONCE_BYTES);
    $tag = '';
    $ciphertext = openssl_encrypt($plaintext, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $nonce, $tag, $aad, SENTRYIQ_GCM_TAG_BYTES);
    if ($ciphertext === false || strlen($tag) !== SENTRYIQ_GCM_TAG_BYTES) throw new RuntimeException('Unable to encrypt the secure object.');

    return json_encode([
        'version' => 1,
        'cipher' => 'aes-256-gcm',
        'aad' => base64_encode($aad),
        'nonce' => base64_encode($nonce),
        'tag' => base64_encode($tag),
        'ciphertext' => base64_encode($ciphertext),
    ], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
}

function vault_decrypt_blob_with_key(string $envelopeJson, string $context, string $key): string|false
{
    if (strlen($key) !== 32 || $envelopeJson === '') return false;

    try {
        $envelope = json_decode($envelopeJson, true, 16, JSON_THROW_ON_ERROR);
    } catch (Throwable) {
        return false;
    }
    if (!is_array($envelope) || ($envelope['version'] ?? null) !== 1 || ($envelope['cipher'] ?? '') !== 'aes-256-gcm') return false;

    $aad = vault_decode_base64((string)($envelope['aad'] ?? ''));
    $nonce = vault_decode_base64((string)($envelope['nonce'] ?? ''), SENTRYIQ_GCM_NONCE_BYTES);
    $tag = vault_decode_base64((string)($envelope['tag'] ?? ''), SENTRYIQ_GCM_TAG_BYTES);
    $ciphertext = vault_decode_base64((string)($envelope['ciphertext'] ?? ''));
    if ($aad === false || $nonce === false || $tag === false || $ciphertext === false) return false;

    try {
        if (!hash_equals(vault_blob_aad($context), $aad)) return false;
    } catch (Throwable) {
        return false;
    }

    $plaintext = openssl_decrypt($ciphertext, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $nonce, $tag, $aad);
    return is_string($plaintext) ? $plaintext : false;
}

function vault_unlock(string $password): array|false
{
    $parts = vault_read_envelope();
    $vmk = vault_unwrap_vmk_with_password($parts['envelope'], $password);
    if ($vmk === false) throw new RuntimeException('vault_unlock:key_wrap_failed');
    $plaintext = openssl_decrypt($parts['ciphertext'], 'aes-256-gcm', $vmk, OPENSSL_RAW_DATA, $parts['nonce'], $parts['tag'], $parts['aad']);
    if ($plaintext === false) throw new RuntimeException('vault_unlock:gcm_decrypt_failed');
    try { $records = json_decode($plaintext, true, 16, JSON_THROW_ON_ERROR); }
    catch (Throwable) { throw new RuntimeException('vault_unlock:plaintext_json_failed'); }
    if (!is_array($records)) throw new RuntimeException('vault_unlock:plaintext_not_array');
    return ['key'=>$vmk,'records'=>normalize_vault_records($records),'kdf'=>$parts['kdf']];
}

function vault_browser_auth_verifier_path(): string
{
    return SENTRYIQ_DATA_DIR . '/vault_browser_auth_verifier.bin';
}

function vault_browser_auth_derive_verifier(string $masterKey): string
{
    if (strlen($masterKey) !== 32) throw new RuntimeException('Invalid Vault Master Key for browser authentication.');
    return hash_hkdf('sha256', $masterKey, 32, 'SentryIQ browser login verifier v1', 'SentryIQ browser auth salt v1');
}

/**
 * Persist a one-way, random-key-derived browser authentication verifier.
 * This verifier can authorize a browser session but is not the Vault Master Key
 * and cannot decrypt the Vault or Documents payloads.
 */
function vault_browser_auth_store_verifier(string $verifier): bool
{
    if (strlen($verifier) !== 32 || !ensure_sentryiq_data_directory()) return false;
    $path = vault_browser_auth_verifier_path();
    try {
        return vault_with_envelope_lock(static function () use ($path, $verifier): bool {
            if (is_link($path) || file_exists($path)) return false;
            $temporary = $path . '.tmp-' . bin2hex(random_bytes(12));
            $handle = @fopen($temporary, 'xb');
            if (!is_resource($handle)) return false;
            $ok = false;
            try {
                if (!@chmod($temporary, 0600)) return false;
                $written = 0;
                while ($written < 32) {
                    $count = fwrite($handle, substr($verifier, $written));
                    if (!is_int($count) || $count <= 0) return false;
                    $written += $count;
                }
                if (!fflush($handle)) return false;
                if (function_exists('fsync') && !@fsync($handle)) return false;
                $opened = fstat($handle);
                $linked = @lstat($temporary);
                if (!is_array($opened) || !is_array($linked)
                    || (($linked['mode'] & 0170000) !== 0100000)
                    || $opened['dev'] !== $linked['dev'] || $opened['ino'] !== $linked['ino']
                    || (int)$opened['size'] !== 32 || (((int)$opened['mode'] & 0077) !== 0)) return false;
                $ok = true;
            } finally {
                fclose($handle);
                if (!$ok) @unlink($temporary);
            }
            if (!$ok || is_link($path) || file_exists($path) || !@rename($temporary, $path)) {
                @unlink($temporary);
                return false;
            }
            @chmod($path, 0600);
            return true;
        });
    } catch (Throwable) {
        return false;
    }
}

function vault_browser_auth_ensure_verifier(string $masterKey): bool
{
    if (strlen($masterKey) !== 32 || !ensure_sentryiq_data_directory()) return false;
    $path = vault_browser_auth_verifier_path();
    $expected = vault_browser_auth_derive_verifier($masterKey);
    try {
        return vault_with_envelope_lock(static function () use ($path, $expected): bool {
            if (is_link($path)) return false;
            if (is_file($path)) {
                $handle = @fopen($path, 'rb');
                if (!is_resource($handle)) return false;
                try {
                    $opened = fstat($handle);
                    $linked = @lstat($path);
                    $stored = stream_get_contents($handle, 33);
                    if (!is_array($opened) || !is_array($linked)
                        || (($linked['mode'] & 0170000) !== 0100000)
                        || $opened['dev'] !== $linked['dev'] || $opened['ino'] !== $linked['ino']
                        || (((int)$opened['mode'] & 0077) !== 0)
                        || !is_string($stored) || strlen($stored) !== 32) return false;
                } finally { fclose($handle); }
                return hash_equals($expected, $stored);
            }
            $temporary = $path . '.tmp-' . bin2hex(random_bytes(12));
            $handle = @fopen($temporary, 'xb');
            if (!is_resource($handle)) return false;
            $ok = false;
            try {
                if (!@chmod($temporary, 0600)) return false;
                $written = 0;
                while ($written < 32) {
                    $count = fwrite($handle, substr($expected, $written));
                    if (!is_int($count) || $count <= 0) return false;
                    $written += $count;
                }
                if (!fflush($handle)) return false;
                if (function_exists('fsync') && !@fsync($handle)) return false;
                $opened = fstat($handle);
                $linked = @lstat($temporary);
                if (!is_array($opened) || !is_array($linked)
                    || (($linked['mode'] & 0170000) !== 0100000)
                    || $opened['dev'] !== $linked['dev'] || $opened['ino'] !== $linked['ino']
                    || (int)$opened['size'] !== 32 || (((int)$opened['mode'] & 0077) !== 0)) return false;
                $ok = true;
            } finally {
                fclose($handle);
                if (!$ok) @unlink($temporary);
            }
            if (!$ok || is_link($path) || file_exists($path) || !@rename($temporary, $path)) {
                @unlink($temporary);
                return false;
            }
            @chmod($path, 0600);
            return true;
        });
    } catch (Throwable) {
        return false;
    }
}

function vault_browser_auth_verify_proof(string $challenge, string $proof): bool
{
    if (strlen($challenge) !== 32 || strlen($proof) !== 32) return false;
    $path = vault_browser_auth_verifier_path();
    if (is_link($path) || !is_file($path)) return false;
    $handle = @fopen($path, 'rb');
    if (!is_resource($handle)) return false;
    try {
        $opened = fstat($handle);
        $linked = @lstat($path);
        $verifier = stream_get_contents($handle, 33);
        if (!is_array($opened) || !is_array($linked)
            || (($linked['mode'] & 0170000) !== 0100000)
            || $opened['dev'] !== $linked['dev'] || $opened['ino'] !== $linked['ino']
            || (((int)$opened['mode'] & 0077) !== 0)
            || !is_string($verifier) || strlen($verifier) !== 32) return false;
    } finally { fclose($handle); }
    return hash_equals(hash_hmac('sha256', $challenge, $verifier, true), $proof);
}

function vault_initialize(string $password, array $records = []): bool
{
    unset($GLOBALS['SENTRYIQ_VAULT_READ_REVISION']);
    if (is_file(DATA_FILE) || is_link(DATA_FILE)) return false;
    if (strlen($password) < 12) return false;
    if (!ensure_sentryiq_data_directory()) return false;
    try {
        $salt=random_bytes(SODIUM_CRYPTO_PWHASH_SALTBYTES);
        $kdf=vault_kdf_metadata($salt,SENTRYIQ_KDF_OPSLIMIT,SENTRYIQ_KDF_MEMLIMIT);
        $vmk=random_bytes(32);
        $wrapped=vault_wrap_vmk_with_password($vmk,$password,$kdf);
        if (!vault_write_encrypted_records(normalize_vault_records($records),$vmk,$kdf,$wrapped)) return false;
        if (!vault_browser_auth_ensure_verifier($vmk)) {
            @unlink(DATA_FILE);
            return false;
        }
        return true;
    } catch(Throwable $exception) {
        error_log('SentryIQ vault initialization failure: '.$exception::class.': '.$exception->getMessage());
        return false;
    }
}
/**
 * Run vault envelope operations under the same lock used by the ciphertext-only
 * transport. All writers must serialize against this lock.
 */
function vault_with_envelope_lock(callable $callback): mixed
{
    ensure_sentryiq_data_directory();
    $lockPath = SENTRYIQ_DATA_DIR . '/.vault-envelope.lock';
    if (is_link($lockPath)) throw new RuntimeException('Vault lock is a symbolic link.');
    $lock = @fopen($lockPath, 'c');
    if ($lock === false) throw new RuntimeException('Unable to open Vault lock.');
    try {
        $opened = fstat($lock);
        $linked = @lstat($lockPath);
        if (!is_array($opened) || !is_array($linked)
            || (($linked['mode'] & 0170000) !== 0100000)
            || $opened['dev'] !== $linked['dev']
            || $opened['ino'] !== $linked['ino']) {
            throw new RuntimeException('Vault lock path changed unexpectedly.');
        }
        if (!@chmod($lockPath, 0600) || !flock($lock, LOCK_EX)) {
            throw new RuntimeException('Unable to acquire Vault lock.');
        }
        return $callback();
    } finally {
        @flock($lock, LOCK_UN);
        fclose($lock);
    }
}

function vault_atomic_replace_envelope_unlocked(array $envelope): bool
{
    $encoded = json_encode($envelope, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
    if (strlen($encoded) > 32 * 1024 * 1024 || is_link(DATA_FILE)) return false;
    $tmp = DATA_FILE . '.tmp-' . bin2hex(random_bytes(12));
    $handle = @fopen($tmp, 'xb');
    if ($handle === false) return false;
    $ok = false;
    try {
        if (!@chmod($tmp, 0600)) return false;
        $offset = 0;
        $length = strlen($encoded);
        while ($offset < $length) {
            $written = fwrite($handle, substr($encoded, $offset));
            if (!is_int($written) || $written <= 0) return false;
            $offset += $written;
        }
        if (!fflush($handle)) return false;
        if (function_exists('fsync') && !@fsync($handle)) return false;
        $ok = true;
    } finally {
        fclose($handle);
        if (!$ok) @unlink($tmp);
    }
    if (!$ok || !@rename($tmp, DATA_FILE)) {
        @unlink($tmp);
        return false;
    }
    @chmod(DATA_FILE, 0600);
    return true;
}

function vault_write_encrypted_records(array $dataMatrix, string $masterKey, array $kdf, ?array $keyWrap = null): bool
{
    if (strlen($masterKey) !== 32 || !ensure_sentryiq_data_directory()) return false;
    if (!isset($kdf['salt'], $kdf['opslimit'], $kdf['memlimit'])) return false;
    $expectedRevision = $GLOBALS['SENTRYIQ_VAULT_READ_REVISION'] ?? null;

    try {
        return vault_with_envelope_lock(static function () use ($dataMatrix, $masterKey, $kdf, $keyWrap, $expectedRevision): bool {
            $exists = is_file(DATA_FILE) && !is_link(DATA_FILE);
            if (is_link(DATA_FILE)) return false;
            $existingEnvelope = null;
            if ($exists) {
                $raw = @file_get_contents(DATA_FILE);
                if (!is_string($raw) || $raw === '' || strlen($raw) > 32 * 1024 * 1024) return false;
                $actualRevision = hash('sha256', $raw);
                if (!is_string($expectedRevision) || $expectedRevision === ''
                    || !hash_equals($expectedRevision, $actualRevision)) {
                    return false;
                }
                $parts = vault_read_envelope();
                $existingEnvelope = $parts['envelope'];
                if ($keyWrap === null) {
                    $keyWrap = is_array($existingEnvelope['key_wrap'] ?? null)
                        ? $existingEnvelope['key_wrap'] : null;
                }
            } elseif ($expectedRevision !== null) {
                return false;
            }

            if (!is_array($keyWrap)) return false;
            $aad = vault_build_aad($kdf);
            $nonce = random_bytes(SENTRYIQ_GCM_NONCE_BYTES);
            $plaintext = json_encode(normalize_vault_records($dataMatrix), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
            $tag = '';
            $ciphertext = openssl_encrypt($plaintext, 'aes-256-gcm', $masterKey, OPENSSL_RAW_DATA, $nonce, $tag, $aad, SENTRYIQ_GCM_TAG_BYTES);
            if ($ciphertext === false || strlen($tag) !== SENTRYIQ_GCM_TAG_BYTES) return false;

            $envelope = [
                'version' => SENTRYIQ_VAULT_VERSION,
                'kdf' => $kdf,
                'key_wrap' => $keyWrap,
                'cipher' => ['name'=>'aes-256-gcm','nonce_bytes'=>SENTRYIQ_GCM_NONCE_BYTES,'tag_bytes'=>SENTRYIQ_GCM_TAG_BYTES],
                'aad' => base64_encode($aad),
                'nonce' => base64_encode($nonce),
                'tag' => base64_encode($tag),
                'ciphertext' => base64_encode($ciphertext),
            ];
            // Record mutations must never silently discard the recovery wrapper.
            if (is_array($existingEnvelope['recovery_wrap'] ?? null)) {
                $envelope['recovery_wrap'] = $existingEnvelope['recovery_wrap'];
            }
            return vault_atomic_replace_envelope_unlocked($envelope);
        });
    } catch (Throwable $exception) {
        error_log('SentryIQ vault transaction write failed: ' . $exception::class . ': ' . $exception->getMessage());
        return false;
    }
}

function load_passwords(?string $explicitKey = null): array|bool
{
    $key = $explicitKey ?? ($_SESSION['master_key'] ?? null);
    if (!is_string($key) || strlen($key) !== 32) return false;

    // Capture a stable raw-envelope revision alongside the decrypted snapshot.
    // Writers compare this revision under the shared exclusive lock to reject stale
    // read-modify-write requests instead of silently losing another request's update.
    $rawBefore = @file_get_contents(DATA_FILE);
    if (!is_string($rawBefore) || $rawBefore === '' || strlen($rawBefore) > 32 * 1024 * 1024) return false;
    $parts = vault_read_envelope();
    $rawAfter = @file_get_contents(DATA_FILE);
    if (!is_string($rawAfter) || !hash_equals(hash('sha256', $rawBefore), hash('sha256', $rawAfter))) return false;

    $plaintext = openssl_decrypt(
        $parts['ciphertext'],
        'aes-256-gcm',
        $key,
        OPENSSL_RAW_DATA,
        $parts['nonce'],
        $parts['tag'],
        $parts['aad']
    );
    if ($plaintext === false) return false;

    $records = json_decode($plaintext, true);
    if (!is_array($records)) return false;

    $GLOBALS['SENTRYIQ_VAULT_READ_REVISION'] = hash('sha256', $rawAfter);
    return normalize_vault_records($records);
}
