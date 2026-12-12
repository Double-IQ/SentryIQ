<?php

declare(strict_types=1);

require_once dirname(__DIR__) . '/security_bootstrap.php';
sentryiq_security_bootstrap();

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store, private');
header('X-Content-Type-Options: nosniff');

function vaultInitializeJson(array $payload, int $status = 200): never
{
    http_response_code($status);
    echo json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
    exit;
}

function vaultInitializeKeys(array $value, array $expected): bool
{
    $keys = array_keys($value);
    sort($keys);
    sort($expected);
    return $keys === $expected;
}

function vaultInitializeBase64(mixed $value, int $length = 0): bool
{
    if (!is_string($value) || $value === '' || !preg_match('/^(?:[A-Za-z0-9+\/]{4})*(?:[A-Za-z0-9+\/]{2}==|[A-Za-z0-9+\/]{3}=)?$/', $value)) return false;
    $decoded = base64_decode($value, true);
    return is_string($decoded) && base64_encode($decoded) === $value && ($length === 0 || strlen($decoded) === $length);
}

function vaultInitializeValidateEnvelope(array $envelope): void
{
    if (!vaultInitializeKeys($envelope, ['version','kdf','cipher','aad','nonce','tag','ciphertext','key_wrap','recovery_wrap'])
        || ($envelope['version'] ?? null) !== SENTRYIQ_VAULT_VERSION) {
        throw new RuntimeException('Initial Vault envelope fields or version are invalid.');
    }
    $kdf = $envelope['kdf'] ?? null;
    if (!is_array($kdf) || !vaultInitializeKeys($kdf, ['name','opslimit','memlimit','salt'])
        || ($kdf['name'] ?? '') !== 'argon2id13'
        || !is_int($kdf['opslimit'] ?? null) || !is_int($kdf['memlimit'] ?? null)
        || !vaultInitializeBase64($kdf['salt'] ?? null, SODIUM_CRYPTO_PWHASH_SALTBYTES)) {
        throw new RuntimeException('Initial Vault KDF metadata is invalid.');
    }
    \SentryIQ\Security\VaultKdfPolicy::assertValid($kdf['opslimit'], $kdf['memlimit']);
    $cipher = $envelope['cipher'] ?? null;
    if (!is_array($cipher) || !vaultInitializeKeys($cipher, ['name','nonce_bytes','tag_bytes'])
        || ($cipher['name'] ?? '') !== 'aes-256-gcm'
        || ($cipher['nonce_bytes'] ?? null) !== SENTRYIQ_GCM_NONCE_BYTES
        || ($cipher['tag_bytes'] ?? null) !== SENTRYIQ_GCM_TAG_BYTES
        || !vaultInitializeBase64($envelope['aad'] ?? null)
        || !hash_equals(base64_encode(vault_build_aad($kdf)), (string)$envelope['aad']
        )
        || !vaultInitializeBase64($envelope['nonce'] ?? null, SENTRYIQ_GCM_NONCE_BYTES)
        || !vaultInitializeBase64($envelope['tag'] ?? null, SENTRYIQ_GCM_TAG_BYTES)
        || !vaultInitializeBase64($envelope['ciphertext'] ?? null)) {
        throw new RuntimeException('Initial Vault ciphertext envelope is invalid.');
    }
    $ciphertext = base64_decode((string)$envelope['ciphertext'], true);
    if (!is_string($ciphertext) || strlen($ciphertext) < 1 || strlen($ciphertext) > 32 * 1024 * 1024) {
        throw new RuntimeException('Initial Vault ciphertext size is invalid.');
    }

    $keyWrap = $envelope['key_wrap'] ?? null;
    if (!is_array($keyWrap) || !vaultInitializeKeys($keyWrap, ['version','cipher','aad','nonce','tag','ciphertext'])
        || ($keyWrap['version'] ?? null) !== SENTRYIQ_KEY_WRAP_VERSION
        || ($keyWrap['cipher'] ?? '') !== 'aes-256-gcm'
        || !vaultInitializeBase64($keyWrap['aad'] ?? null)
        || !hash_equals(base64_encode(vault_build_key_wrap_aad()), (string)$keyWrap['aad'])
        || !vaultInitializeBase64($keyWrap['nonce'] ?? null, SENTRYIQ_GCM_NONCE_BYTES)
        || !vaultInitializeBase64($keyWrap['tag'] ?? null, SENTRYIQ_GCM_TAG_BYTES)
        || !vaultInitializeBase64($keyWrap['ciphertext'] ?? null, 32)) {
        throw new RuntimeException('Initial password VMK wrapper is invalid.');
    }

    $recovery = $envelope['recovery_wrap'] ?? null;
    if (!is_array($recovery) || !vaultInitializeKeys($recovery, ['version','cipher','kdf','aad','nonce','tag','ciphertext'])
        || ($recovery['version'] ?? null) !== SENTRYIQ_KEY_WRAP_VERSION
        || ($recovery['cipher'] ?? '') !== 'aes-256-gcm') {
        throw new RuntimeException('Initial recovery VMK wrapper is invalid.');
    }
    $recoveryKdf = $recovery['kdf'] ?? null;
    if (!is_array($recoveryKdf) || !vaultInitializeKeys($recoveryKdf, ['name','opslimit','memlimit','salt'])
        || ($recoveryKdf['name'] ?? '') !== 'argon2id13'
        || !is_int($recoveryKdf['opslimit'] ?? null) || !is_int($recoveryKdf['memlimit'] ?? null)
        || !vaultInitializeBase64($recoveryKdf['salt'] ?? null, SODIUM_CRYPTO_PWHASH_SALTBYTES)) {
        throw new RuntimeException('Initial recovery KDF metadata is invalid.');
    }
    \SentryIQ\Security\VaultKdfPolicy::assertValid($recoveryKdf['opslimit'], $recoveryKdf['memlimit']);
    if (!vaultInitializeBase64($recovery['aad'] ?? null)
        || !hash_equals(base64_encode(vault_build_recovery_aad()), (string)$recovery['aad'])
        || !vaultInitializeBase64($recovery['nonce'] ?? null, SENTRYIQ_GCM_NONCE_BYTES)
        || !vaultInitializeBase64($recovery['tag'] ?? null, SENTRYIQ_GCM_TAG_BYTES)
        || !vaultInitializeBase64($recovery['ciphertext'] ?? null, 32)) {
        throw new RuntimeException('Initial recovery VMK wrapper is invalid.');
    }
}

try {
    if ($_SERVER['REQUEST_METHOD'] !== 'POST') vaultInitializeJson(['status'=>'error','message'=>'POST required.'], 405);
    sentryiq_require_csrf();
    if (($_SESSION['first_run_setup_pending'] ?? false) !== true) {
        if (($_SESSION['first_run_setup_complete'] ?? false) === true) {
            vaultInitializeJson(['status'=>'ok','redirect'=>'vault_browser_login.php']);
        }
        vaultInitializeJson(['status'=>'error','message'=>'First-run browser setup is not pending.'], 403);
    }
    $contentLength = (int)($_SERVER['CONTENT_LENGTH'] ?? 0);
    if ($contentLength <= 0 || $contentLength > 65536) {
        vaultInitializeJson(['status'=>'error','message'=>'Initial Vault request size is invalid.'], 413);
    }
    $raw = file_get_contents('php://input', false, null, 0, 65537);
    if (!is_string($raw) || strlen($raw) > 65536) {
        vaultInitializeJson(['status'=>'error','message'=>'Initial Vault request is too large.'], 413);
    }
    $request = json_decode($raw, true, 24, JSON_THROW_ON_ERROR);
    if (!is_array($request) || !vaultInitializeKeys($request, ['envelope','verifier'])) {
        throw new RuntimeException('Initial Vault request fields are invalid.');
    }
    $dataDirectory = sentryiq_data_dir();
    if ($dataDirectory === '' || !is_dir($dataDirectory) || is_link($dataDirectory)) {
        throw new RuntimeException('SentryIQ secure runtime is unavailable.');
    }
    require_once $dataDirectory . '/vault_engine.php';

    $envelope = $request['envelope'] ?? null;
    if (!is_array($envelope)) throw new RuntimeException('Initial Vault envelope is missing.');
    vaultInitializeValidateEnvelope($envelope);
    if (!vaultInitializeBase64($request['verifier'] ?? null, 32)) {
        throw new RuntimeException('Browser authentication verifier is invalid.');
    }
    $verifier = base64_decode((string)$request['verifier'], true);
    if (!is_string($verifier) || strlen($verifier) !== 32) throw new RuntimeException('Browser authentication verifier is invalid.');

    $created = vault_with_envelope_lock(static function () use ($envelope, $verifier): bool {
        $verifierPath = vault_browser_auth_verifier_path();
        if (is_link(DATA_FILE) || is_link($verifierPath)) return false;

        $verifierExists = file_exists($verifierPath);
        $verifierMatches = false;
        if ($verifierExists) {
            $handle = @fopen($verifierPath, 'rb');
            if (!is_resource($handle)) return false;
            try {
                $opened = fstat($handle);
                $linked = @lstat($verifierPath);
                $storedVerifier = stream_get_contents($handle, 33);
                if (!is_array($opened) || !is_array($linked)
                    || (($linked['mode'] & 0170000) !== 0100000)
                    || $opened['dev'] !== $linked['dev'] || $opened['ino'] !== $linked['ino']
                    || (((int)$opened['mode'] & 0077) !== 0)
                    || !is_string($storedVerifier) || strlen($storedVerifier) !== 32) return false;
                $verifierMatches = hash_equals($storedVerifier, $verifier);
            } finally { fclose($handle); }
        }

        if (is_file(DATA_FILE)) {
            if ($verifierExists && !$verifierMatches) return false;
            $raw = @file_get_contents(DATA_FILE);
            if (!is_string($raw) || $raw === '' || strlen($raw) > 32 * 1024 * 1024) return false;
            try { $existing = json_decode($raw, true, 24, JSON_THROW_ON_ERROR); }
            catch (Throwable) { $existing = null; }
            if (!is_array($existing)) return false;
            $existingJson = json_encode($existing, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
            $incomingJson = json_encode($envelope, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
            if (hash_equals(hash('sha256', $incomingJson), hash('sha256', $existingJson))) {
                return $verifierExists || vault_browser_auth_write_verifier_unlocked($verifier);
            }
            // An envelope without a verifier is an interrupted first-run write,
            // not an initialized Vault. A pending owner setup may safely replace it.
            if ($verifierExists) return false;
        } elseif ($verifierExists) {
            // Recover a verifier-first crash window. If the owner re-authorizes
            // setup and supplies a new VMK, an orphan verifier without an
            // envelope is safe to replace because no Vault is yet initialized.
            if ($verifierMatches) return vault_atomic_replace_envelope_unlocked($envelope);
            if (!@unlink($verifierPath)) return false;
            $verifierExists = false;
        }

        if (!vault_atomic_replace_envelope_unlocked($envelope)) return false;
        if (!$verifierExists && !vault_browser_auth_write_verifier_unlocked($verifier)) {
            @unlink(DATA_FILE);
            return false;
        }
        return true;
    });
    if (!$created) throw new RuntimeException('Initial Vault could not be committed safely.');

    unset($_SESSION['first_run_setup_pending'], $_SESSION['first_run_setup_username'], $_SESSION['first_run_setup_email']);
    $_SESSION['first_run_setup_complete'] = true;
    vaultInitializeJson(['status'=>'ok','redirect'=>'vault_browser_login.php']);
} catch (Throwable $exception) {
    error_log('SentryIQ browser first-run initialization failed: '.$exception::class.': '.$exception->getMessage());
    vaultInitializeJson(['status'=>'error','message'=>$exception->getMessage() !== '' ? $exception->getMessage() : 'Initial Vault setup failed.'], 400);
}
