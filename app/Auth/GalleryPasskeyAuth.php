<?php

declare(strict_types=1);

require_once dirname(__DIR__, 2) . '/security_bootstrap.php';
sentryiq_security_bootstrap();
sentryiq_require_browser_auth();
header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store, private');
header('X-Content-Type-Options: nosniff');

require_once dirname(__DIR__, 2) . '/cloud/Gallery/Storage/GalleryKeyStore.php';
require_once dirname(__DIR__, 2) . '/cloud/Gallery/Storage/GalleryRotationLock.php';
require_once dirname(__DIR__, 2) . '/cloud/Gallery/Storage/GalleryRotationStore.php';
require_once dirname(__DIR__, 2) . '/cloud/Gallery/Storage/GalleryObjectStore.php';
require_once dirname(__DIR__, 2) . '/cloud/Gallery/Storage/GalleryVaultKeyWrapStore.php';

use SentryIQCloud\Gallery\Storage\GalleryKeyStore;
use SentryIQCloud\Gallery\Storage\GalleryRotationLock;
use SentryIQCloud\Gallery\Storage\GalleryRotationStore;
use SentryIQCloud\Gallery\Storage\GalleryObjectStore;

function gallery_passkey_json(array $payload, int $status = 200): never
{
    http_response_code($status);
    echo json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
    exit;
}

function gallery_passkey_b64(string $value): string
{
    return rtrim(strtr(base64_encode($value), '+/', '-_'), '=');
}

function gallery_passkey_unb64(string $value): string|false
{
    if ($value === '' || !preg_match('/^[A-Za-z0-9_-]+$/', $value)) return false;
    $padding = strlen($value) % 4;
    if ($padding !== 0) $value .= str_repeat('=', 4 - $padding);
    return base64_decode(strtr($value, '-_', '+/'), true);
}

function gallery_passkey_data_directory(): string
{
    $directory = sentryiq_data_dir();
    if ($directory === '' || !str_starts_with($directory, '/') || !is_dir($directory) || is_link($directory)) {
        throw new RuntimeException('SentryIQ secure runtime is unavailable.');
    }
    $runtime = realpath($directory);
    $documentRoot = isset($_SERVER['DOCUMENT_ROOT']) ? realpath((string)$_SERVER['DOCUMENT_ROOT']) : false;
    if ($runtime === false || (is_string($documentRoot) && $documentRoot !== ''
        && ($runtime === $documentRoot || str_starts_with($runtime . DIRECTORY_SEPARATOR, rtrim($documentRoot, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR)))) {
        throw new RuntimeException('SentryIQ secure runtime must be outside the public web root.');
    }
    return rtrim($runtime, '/');
}

function gallery_passkey_origin(): array
{
    $configFile = dirname(__DIR__, 2) . '/sentryiq_config.php';
    $config = is_file($configFile) ? require $configFile : [];
    $parts = is_array($config) ? parse_url(trim((string)($config['base_url'] ?? ''))) : false;
    if (!is_array($parts) || strtolower((string)($parts['scheme'] ?? '')) !== 'https' || empty($parts['host'])) {
        throw new RuntimeException('SentryIQ HTTPS origin is unavailable.');
    }
    $host = strtolower((string)$parts['host']);
    if (!preg_match('/^[a-z0-9.-]+$/', $host)) throw new RuntimeException('Invalid relying party identifier.');
    $port = isset($parts['port']) ? ':' . (int)$parts['port'] : '';
    return ['origin' => 'https://' . $host . $port, 'rp_id' => $host];
}

function gallery_passkey_store(string $path): array
{
    if (!is_file($path) || is_link($path)) throw new RuntimeException('No registered passkeys are available.');
    $raw = @file_get_contents($path);
    $store = is_string($raw) ? json_decode($raw, true) : null;
    if (!is_array($store) || !is_array($store['credentials'] ?? null)) throw new RuntimeException('Passkey storage is invalid.');
    return $store;
}

function gallery_passkey_save(string $path, array $store): void
{
    $json = json_encode($store, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
    $temporary = $path . '.tmp-' . bin2hex(random_bytes(12));
    $handle = @fopen($temporary, 'xb');
    if ($handle === false) throw new RuntimeException('Unable to update passkey storage.');
    try {
        @chmod($temporary, 0600);
        if (fwrite($handle, $json) !== strlen($json)) throw new RuntimeException('Unable to update passkey storage.');
        fflush($handle);
        if (function_exists('fsync')) @fsync($handle);
    } finally {
        fclose($handle);
    }
    if (!@rename($temporary, $path)) {
        @unlink($temporary);
        throw new RuntimeException('Unable to update passkey storage.');
    }
    @chmod($path, 0600);
}

/**
 * Persist a WebAuthn signature counter without allowing concurrent assertions
 * to overwrite a newer value. The counter lock is intentionally separate from
 * the Gallery rotation lock: passkey authentication is independent of rotation.
 */
function gallery_passkey_store_lock(string $path)
{
    $lockPath = $path . '.lock';
    if (is_link($lockPath)) throw new RuntimeException('Passkey storage lock is invalid.');
    $lock = @fopen($lockPath, 'c');
    if ($lock === false) throw new RuntimeException('Unable to lock passkey storage.');
    @chmod($lockPath, 0600);
    if (!flock($lock, LOCK_EX)) {
        fclose($lock);
        throw new RuntimeException('Unable to lock passkey storage.');
    }
    return $lock;
}

function gallery_passkey_save_counter(string $path, string $credentialId, int $counter): void
{
    $lockPath = $path . '.lock';
    if (is_link($lockPath)) throw new RuntimeException('Passkey counter lock is invalid.');
    $lock = @fopen($lockPath, 'c');
    if ($lock === false) throw new RuntimeException('Unable to lock passkey counter storage.');
    @chmod($lockPath, 0600);
    try {
        if (!flock($lock, LOCK_EX)) throw new RuntimeException('Unable to lock passkey counter storage.');
        $store = gallery_passkey_store($path);
        $found = false;
        foreach ($store['credentials'] as $index => $record) {
            if (!is_array($record) || !is_string($record['credential_id'] ?? null)
                || !hash_equals($record['credential_id'], $credentialId)) continue;
            $previousCounter = (int)($record['sign_count'] ?? 0);
            if ($previousCounter < 0) {
                throw new RuntimeException('Stored passkey signature counter is invalid.');
            }
            // WebAuthn permits zero only while the authenticator's counter is
            // unsupported. Once a nonzero counter has been observed, a reset
            // to zero is a rollback just like any other non-increasing value.
            if ($previousCounter !== 0 || $counter !== 0) {
                if ($counter <= $previousCounter) {
                    throw new RuntimeException('Passkey signature counter validation failed.');
                }
                $store['credentials'][$index]['sign_count'] = $counter;
            }
            $found = true;
            break;
        }
        if (!$found) throw new RuntimeException('Unknown passkey.');
        if ($counter !== 0) gallery_passkey_save($path, $store);
    } finally {
        @flock($lock, LOCK_UN);
        fclose($lock);
    }
}

function gallery_passkey_verify_client(string $clientDataJson, string $challenge, string $origin): void
{
    try {
        $data = json_decode($clientDataJson, true, 16, JSON_THROW_ON_ERROR);
    } catch (Throwable) {
        throw new RuntimeException('Invalid WebAuthn client data.');
    }
    if (!is_array($data) || ($data['type'] ?? '') !== 'webauthn.get' || ($data['origin'] ?? '') !== $origin
        || !is_string($data['challenge'] ?? null) || !hash_equals($challenge, $data['challenge'])
        || ($data['crossOrigin'] ?? false) === true) {
        throw new RuntimeException('WebAuthn assertion validation failed.');
    }
}

function gallery_passkey_verify_authenticator_data(string $authenticatorData, string $rpId): int
{
    if (strlen($authenticatorData) < 37 || !hash_equals(hash('sha256', $rpId, true), substr($authenticatorData, 0, 32))) {
        throw new RuntimeException('WebAuthn relying party validation failed.');
    }
    $flags = ord($authenticatorData[32]);
    if (($flags & 0x01) === 0 || ($flags & 0x04) === 0 || ($flags & 0x40) !== 0) {
        throw new RuntimeException('Passkey user verification failed.');
    }
    return (int)unpack('N', substr($authenticatorData, 33, 4))[1];
}

function gallery_passkey_csrf(array $request): void
{
    $provided = (string)($request['csrf_token'] ?? '');
    $expected = (string)($_SESSION['csrf_token'] ?? '');
    if ($provided === '' || $expected === '' || !hash_equals($expected, $provided)) {
        throw new RuntimeException('Security validation failed.');
    }
}


/**
 * Consume recent passkey verification before attempting a privileged Gallery
 * mutation. Failed attempts must not leave the same assertion authorization
 * reusable for another sensitive request.
 */
function gallery_passkey_consume_verified(): array
{
    $credentialId = (string)($_SESSION['gallery_passkey_verified_credential'] ?? '');
    $verifiedAt = (int)($_SESSION['gallery_passkey_verified_at'] ?? 0);
    unset($_SESSION['gallery_passkey_verified_credential'], $_SESSION['gallery_passkey_verified_at']);
    return ['credential_id' => $credentialId, 'verified_at' => $verifiedAt];
}

function gallery_passkey_keyring_payload(GalleryKeyStore $galleryKeys): ?array
{
    $keyring = $galleryKeys->keyring();
    if ($keyring === null) return null;
    $keys = [];
    foreach ($keyring['keys'] as $keyId => $entry) {
        $keys[$keyId] = [
            'public_key' => $entry['public_key'],
            'private_key_envelope' => $entry['private_key_envelope'],
        ];
    }
    return [
        'version' => 2,
        'active_key_id' => $keyring['active_key_id'],
        'legacy_key_id' => $keyring['legacy_key_id'] ?? null,
        'keys' => $keys,
    ];
}

try {
    $dataDirectory = gallery_passkey_data_directory();
    $passkeyPath = $dataDirectory . '/passkeys.json';
    $galleryKeys = new GalleryKeyStore($dataDirectory . '/gallery_keys.json');
    $galleryObjects = new GalleryObjectStore($dataDirectory . '/gallery_objects.json');
    $galleryVaultWrap = new GalleryVaultKeyWrapStore($dataDirectory . '/gallery_vault_rootkey_wrap.json');
    $rotationJournal = new GalleryRotationStore($dataDirectory . '/gallery_rotation.json');
    $origin = gallery_passkey_origin();

    if ($_SERVER['REQUEST_METHOD'] === 'GET' && (string)($_GET['action'] ?? '') === 'vault-wrap') {
        gallery_passkey_json(['status' => 'ok', 'envelope' => $galleryVaultWrap->read()]);
    }

    if ($_SERVER['REQUEST_METHOD'] === 'GET' && (string)($_GET['action'] ?? '') === 'recovery-envelope') {
        if (!$galleryKeys->isInitialized()) gallery_passkey_json(['status' => 'error', 'message' => 'Secure Gallery has not been initialized.'], 404);
        gallery_passkey_json([
            'status' => 'ok',
            'identity' => [
                'publicKey' => $galleryKeys->publicKey(),
                'privateKeyEnvelope' => $galleryKeys->privateKeyEnvelope(),
                'recoveryEnvelope' => $galleryKeys->recoveryEnvelope(),
                'keyring' => gallery_passkey_keyring_payload($galleryKeys),
            ],
        ]);
    }

    if ($_SERVER['REQUEST_METHOD'] === 'GET' && (string)($_GET['action'] ?? '') === 'keyring') {
        $keyring = $galleryKeys->keyring();
        if ($keyring === null) {
            gallery_passkey_json(['status' => 'error', 'message' => 'Gallery keyring migration is required.'], 409);
        }
        gallery_passkey_json(['status' => 'ok', 'keyring' => gallery_passkey_keyring_payload($galleryKeys)]);
    }

    if ($_SERVER['REQUEST_METHOD'] === 'GET' && (string)($_GET['action'] ?? '') === 'rotation-status') {
        $state = GalleryRotationLock::synchronized($dataDirectory, function () use ($rotationJournal, $galleryObjects, $galleryKeys): array {
            $references = $galleryKeys->activeKeyId() === null
                ? []
                : $galleryObjects->keyReferenceInventory($galleryKeys->legacyKeyId());
            return [
                'rotation' => $rotationJournal->current(),
                'references' => $references,
                'keyIds' => $galleryKeys->keyIds(),
                'activeKeyId' => $galleryKeys->activeKeyId(),
                'legacyKeyId' => $galleryKeys->legacyKeyId(),
            ];
        });
        gallery_passkey_json(['status' => 'ok'] + $state);
    }

    if ($_SERVER['REQUEST_METHOD'] === 'GET' && (string)($_GET['action'] ?? '') === 'devices') {
        if (!$galleryKeys->isInitialized()) {
            gallery_passkey_json(['status' => 'ok', 'devices' => []]);
        }
        $store = gallery_passkey_store($passkeyPath);
        $enrolled = array_fill_keys($galleryKeys->enrolledCredentialIds(), true);
        $devices = [];
        foreach ($store['credentials'] as $record) {
            if (!is_array($record) || !is_string($record['credential_id'] ?? null)) continue;
            $credentialId = $record['credential_id'];
            if (!isset($enrolled[$credentialId])) continue;
            $devices[] = [
                'credentialId' => $credentialId,
                'createdAt' => (int)($record['created_at'] ?? 0),
            ];
        }
        gallery_passkey_json(['status' => 'ok', 'devices' => $devices]);
    }

    if ($_SERVER['REQUEST_METHOD'] === 'GET' && (string)($_GET['action'] ?? '') === 'options') {
        $store = gallery_passkey_store($passkeyPath);
        if ($galleryKeys->isInitialized()) {
            $accountSalt = gallery_passkey_unb64((string)$galleryKeys->accountSalt());
            if ($accountSalt === false || strlen($accountSalt) !== 32) throw new RuntimeException('Gallery PRF salt is invalid.');
        } else {
            $accountSalt = gallery_passkey_unb64((string)($_SESSION['gallery_prf_salt'] ?? ''));
            if ($accountSalt === false || strlen($accountSalt) !== 32) {
                $accountSalt = random_bytes(32);
                $_SESSION['gallery_prf_salt'] = gallery_passkey_b64($accountSalt);
            }
        }
        $challenge = random_bytes(32);
        $_SESSION['gallery_passkey_challenge'] = gallery_passkey_b64($challenge);
        $_SESSION['gallery_passkey_challenge_at'] = time();
        $allowCredentials = [];
        foreach ($store['credentials'] as $record) {
            if (!is_array($record) || !is_string($record['credential_id'] ?? null)) continue;
            $credentialBytes = gallery_passkey_unb64($record['credential_id']);
            if ($credentialBytes === false || strlen($credentialBytes) < 16) continue;
            $allowCredentials[] = ['type' => 'public-key', 'id' => $record['credential_id']];
        }
        if ($allowCredentials === []) throw new RuntimeException('No usable passkeys are registered.');
        gallery_passkey_json([
            'status' => 'ok',
            'options' => [
                'challenge' => gallery_passkey_b64($challenge),
                'rpId' => $origin['rp_id'],
                'allowCredentials' => $allowCredentials,
                'userVerification' => 'required',
                'timeout' => 60000,
                'extensions' => [
                    'prf' => [
                        'eval' => ['first' => gallery_passkey_b64($accountSalt)],
                    ],
                ],
            ],
        ]);
    }

    if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
        header('Allow: GET, POST');
        gallery_passkey_json(['status' => 'error', 'message' => 'Unsupported request method.'], 405);
    }

    $raw = file_get_contents('php://input');
    if (!is_string($raw) || strlen($raw) > 65536) throw new RuntimeException('Invalid Gallery passkey request.');
    $request = json_decode($raw, true, 32, JSON_THROW_ON_ERROR);
    if (!is_array($request)) throw new RuntimeException('Invalid Gallery passkey request.');
    gallery_passkey_csrf($request);

    $action = (string)($request['action'] ?? '');
    if ($action === 'save-vault-wrap') {
        sentryiq_require_browser_fresh_auth();
        $envelope = $request['envelope'] ?? null;
        if (!is_array($envelope)) throw new RuntimeException('Gallery Vault-key wrapper is missing.');
        $galleryVaultWrap->write($envelope);
        gallery_passkey_json(['status' => 'ok', 'stored' => true]);
    }
    if ($action === 'verify') {
        if (array_key_exists('prf', $request) || array_key_exists('prf_output', $request)) {
            throw new RuntimeException('PRF output must remain in the browser.');
        }
        $store = gallery_passkey_store($passkeyPath);
        $challenge = gallery_passkey_unb64((string)($_SESSION['gallery_passkey_challenge'] ?? ''));
        $challengeAt = (int)($_SESSION['gallery_passkey_challenge_at'] ?? 0);
        // Consume the assertion challenge on first POST, including failed attempts.
        unset($_SESSION['gallery_passkey_challenge'], $_SESSION['gallery_passkey_challenge_at']);
        if ($challenge === false || strlen($challenge) !== 32 || $challengeAt < time() - 120) {
            throw new RuntimeException('Gallery passkey challenge expired.');
        }

        $credentialIdBytes = gallery_passkey_unb64((string)($request['rawId'] ?? ''));
        $clientData = gallery_passkey_unb64((string)($request['clientDataJSON'] ?? ''));
        $authenticatorData = gallery_passkey_unb64((string)($request['authenticatorData'] ?? ''));
        $signature = gallery_passkey_unb64((string)($request['signature'] ?? ''));
        if ($credentialIdBytes === false || $clientData === false || $authenticatorData === false || $signature === false) {
            throw new RuntimeException('Incomplete Gallery passkey assertion.');
        }

        $credentialId = gallery_passkey_b64($credentialIdBytes);
        $foundIndex = null;
        $record = null;
        foreach ($store['credentials'] as $index => $candidate) {
            if (is_array($candidate) && is_string($candidate['credential_id'] ?? null)
                && hash_equals($candidate['credential_id'], $credentialId)) {
                $foundIndex = $index;
                $record = $candidate;
                break;
            }
        }
        if (!is_array($record) || $foundIndex === null) throw new RuntimeException('Unknown passkey.');

        gallery_passkey_verify_client($clientData, gallery_passkey_b64($challenge), $origin['origin']);
        $counter = gallery_passkey_verify_authenticator_data($authenticatorData, $origin['rp_id']);
        $publicKeyDer = gallery_passkey_unb64((string)($record['public_key'] ?? ''));
        if ($publicKeyDer === false) throw new RuntimeException('Stored passkey public key is invalid.');
        $publicKey = @openssl_pkey_get_public($publicKeyDer);
        if ($publicKey === false) throw new RuntimeException('Stored passkey public key is invalid.');
        $clientHash = hash('sha256', $clientData, true);
        if (openssl_verify($authenticatorData . $clientHash, $signature, $publicKey, OPENSSL_ALGO_SHA256) !== 1) {
            throw new RuntimeException('Passkey signature verification failed.');
        }

        // Re-read and compare under a dedicated lock so simultaneous assertions
        // cannot both accept the same counter and overwrite each other's update.
        gallery_passkey_save_counter($passkeyPath, $credentialId, $counter);

        unset($_SESSION['gallery_passkey_challenge'], $_SESSION['gallery_passkey_challenge_at']);
        $_SESSION['gallery_passkey_verified_credential'] = $credentialId;
        $_SESSION['gallery_passkey_verified_at'] = time();

        $identity = null;
        if ($galleryKeys->isInitialized()) {
            $identity = [
                'publicKey' => $galleryKeys->publicKey(),
                'privateKeyEnvelope' => $galleryKeys->privateKeyEnvelope(),
                'credentialEnvelope' => $galleryKeys->credentialEnvelope($credentialId),
                'recoveryEnvelope' => $galleryKeys->recoveryEnvelope(),
                'keyring' => gallery_passkey_keyring_payload($galleryKeys),
            ];
        }
        gallery_passkey_json(['status' => 'ok', 'credentialId' => $credentialId, 'identity' => $identity]);
    }

    if ($action === 'initialize') {
        $credentialId = (string)($request['credentialId'] ?? '');
        $verification = gallery_passkey_consume_verified();
        $verifiedId = $verification['credential_id'];
        $verifiedAt = $verification['verified_at'];
        if ($credentialId === '' || $verifiedId === '' || !hash_equals($verifiedId, $credentialId)
            || $verifiedAt < time() - 300) throw new RuntimeException('Verify a passkey before initializing Gallery encryption.');
        // Lock order is always passkey store first, then Gallery rotation lock.
        $passkeyLock = gallery_passkey_store_lock($passkeyPath);
        try {
            $store = gallery_passkey_store($passkeyPath);
            $knownCredential = false;
            foreach ($store['credentials'] as $record) {
                if (is_array($record) && hash_equals((string)($record['credential_id'] ?? ''), $credentialId)) $knownCredential = true;
            }
            if (!$knownCredential) throw new RuntimeException('Unknown passkey.');
            $credentialEnvelope = (array)($request['credentialEnvelope'] ?? []);
            $expectedGallerySalt = (string)($_SESSION['gallery_prf_salt'] ?? '');
            if ($expectedGallerySalt === '' || !hash_equals($expectedGallerySalt, (string)($credentialEnvelope['salt'] ?? ''))) {
                throw new RuntimeException('Gallery passkey envelope does not match the active Gallery PRF salt.');
            }
            GalleryRotationLock::synchronized($dataDirectory, function () use ($galleryKeys, $rotationJournal, $request, $credentialId, $credentialEnvelope): void {
                $rotation = $rotationJournal->current();
                if (is_array($rotation) && in_array(($rotation['status'] ?? ''), ['running', 'ready_to_retire'], true)) {
                    throw new RuntimeException('Gallery encryption cannot be initialized while key rotation is active or awaiting retirement.');
                }
                if ($galleryKeys->isInitialized()) throw new RuntimeException('Secure Gallery has already been initialized.');
                $galleryKeys->initialize(
                    (array)($request['publicKey'] ?? []),
                    (array)($request['privateKeyEnvelope'] ?? []),
                    $credentialId,
                    $credentialEnvelope,
                    (array)($request['recoveryEnvelope'] ?? [])
                );
            });
        } finally {
            @flock($passkeyLock, LOCK_UN);
            fclose($passkeyLock);
        }
        unset($_SESSION['gallery_passkey_verified_credential'], $_SESSION['gallery_passkey_verified_at'], $_SESSION['gallery_prf_salt']);
        gallery_passkey_json(['status' => 'ok']);
    }

    if ($action === 'add_credential') {
        $credentialId = (string)($request['credentialId'] ?? '');
        $verification = gallery_passkey_consume_verified();
        $verifiedId = $verification['credential_id'];
        $verifiedAt = $verification['verified_at'];
        if ($credentialId === '' || $verifiedId === '' || !hash_equals($verifiedId, $credentialId)
            || $verifiedAt < time() - 300) throw new RuntimeException('Verify a passkey before adding its Gallery envelope.');
        $passkeyLock = gallery_passkey_store_lock($passkeyPath);
        try {
            $store = gallery_passkey_store($passkeyPath);
            $knownCredential = false;
            foreach ($store['credentials'] as $record) {
                if (is_array($record) && hash_equals((string)($record['credential_id'] ?? ''), $credentialId)) $knownCredential = true;
            }
            if (!$knownCredential) throw new RuntimeException('Unknown passkey.');
            GalleryRotationLock::synchronized($dataDirectory, function () use ($galleryKeys, $rotationJournal, $credentialId, $request): void {
                $rotation = $rotationJournal->current();
                if (is_array($rotation) && in_array(($rotation['status'] ?? ''), ['running', 'ready_to_retire'], true)) {
                    throw new RuntimeException('A Gallery device cannot be enrolled while key rotation is active or awaiting retirement.');
                }
                if (!$galleryKeys->isInitialized()) throw new RuntimeException('Secure Gallery has not been initialized.');
                if ($galleryKeys->credentialEnvelope($credentialId) !== null) throw new RuntimeException('This passkey is already enrolled for Gallery.');
                $galleryKeys->addCredentialEnvelope($credentialId, (array)($request['credentialEnvelope'] ?? []));
            });
        } finally {
            @flock($passkeyLock, LOCK_UN);
            fclose($passkeyLock);
        }
        unset($_SESSION['gallery_passkey_verified_credential'], $_SESSION['gallery_passkey_verified_at']);
        gallery_passkey_json(['status' => 'ok']);
    }

    if ($action === 'begin_rotation') {
        $verification = gallery_passkey_consume_verified();
        $verifiedId = $verification['credential_id'];
        $verifiedAt = $verification['verified_at'];
        if ($verifiedId === '' || $verifiedAt < time() - 180 || $galleryKeys->credentialEnvelope($verifiedId) === null) {
            throw new RuntimeException('Verify an enrolled Gallery passkey before starting key rotation.');
        }
        $targetKeyId = (string)($request['targetKeyId'] ?? '');
        $rotation = GalleryRotationLock::synchronized($dataDirectory, function () use ($galleryKeys, $rotationJournal, $targetKeyId, $verifiedId): array {
            if ($galleryKeys->credentialEnvelope($verifiedId) === null) throw new RuntimeException('The verified passkey is no longer enrolled for Gallery management.');
            $existing = $rotationJournal->current();
            if (is_array($existing) && ($existing['status'] ?? '') === 'running') {
                if (($existing['to_key_id'] ?? '') !== $targetKeyId) throw new RuntimeException('A different Gallery key rotation is already running.');
                $active = $galleryKeys->activeKeyId();
                if ($active === ($existing['from_key_id'] ?? null)) $galleryKeys->activateWrappingKey($targetKeyId);
                elseif ($active !== $targetKeyId) throw new RuntimeException('Gallery active key does not match the rotation journal.');
                return $existing;
            }
            $fromKeyId = $galleryKeys->activeKeyId();
            if ($fromKeyId === null || !in_array($targetKeyId, $galleryKeys->keyIds(), true) || $targetKeyId === $fromKeyId) {
                throw new RuntimeException('Select a different enrolled Gallery encryption key.');
            }
            $started = $rotationJournal->begin($fromKeyId, $targetKeyId);
            try {
                $galleryKeys->activateWrappingKey($targetKeyId);
            } catch (Throwable $exception) {
                $rotationJournal->abort($started['id']);
                throw $exception;
            }
            return $started;
        });
        unset($_SESSION['gallery_passkey_verified_credential'], $_SESSION['gallery_passkey_verified_at']);
        gallery_passkey_json(['status' => 'ok', 'rotation' => $rotation]);
    }

    if ($action === 'abort_rotation') {
        $verification = gallery_passkey_consume_verified();
        $verifiedId = $verification['credential_id'];
        $verifiedAt = $verification['verified_at'];
        if ($verifiedId === '' || $verifiedAt < time() - 180 || $galleryKeys->credentialEnvelope($verifiedId) === null) {
            throw new RuntimeException('Verify an enrolled Gallery passkey before aborting key rotation.');
        }
        $rotation = GalleryRotationLock::synchronized($dataDirectory, function () use ($galleryKeys, $rotationJournal, $verifiedId): array {
            if ($galleryKeys->credentialEnvelope($verifiedId) === null) throw new RuntimeException('The verified passkey is no longer enrolled for Gallery management.');
            $current = $rotationJournal->current();
            if (!is_array($current) || !in_array(($current['status'] ?? ''), ['running', 'ready_to_retire'], true)) {
                throw new RuntimeException('No active Gallery key rotation is available.');
            }
            $active = $galleryKeys->activeKeyId();
            if ($active === ($current['to_key_id'] ?? null)) $galleryKeys->activateWrappingKey((string)$current['from_key_id']);
            elseif ($active !== ($current['from_key_id'] ?? null)) throw new RuntimeException('Gallery active key does not match the rotation journal.');
            return $rotationJournal->abort((string)$current['id']);
        });
        unset($_SESSION['gallery_passkey_verified_credential'], $_SESSION['gallery_passkey_verified_at']);
        gallery_passkey_json(['status' => 'ok', 'rotation' => $rotation]);
    }

    if ($action === 'finalize_rotation') {
        $verification = gallery_passkey_consume_verified();
        $verifiedId = $verification['credential_id'];
        $verifiedAt = $verification['verified_at'];
        if ($verifiedId === '' || $verifiedAt < time() - 180 || $galleryKeys->credentialEnvelope($verifiedId) === null) {
            throw new RuntimeException('Verify an enrolled Gallery passkey before finalizing key rotation.');
        }
        $rotation = GalleryRotationLock::synchronized($dataDirectory, function () use ($galleryKeys, $galleryObjects, $rotationJournal, $verifiedId): array {
            if ($galleryKeys->credentialEnvelope($verifiedId) === null) throw new RuntimeException('The verified passkey is no longer enrolled for Gallery management.');
            $current = $rotationJournal->current();
            if (!is_array($current) || !in_array(($current['status'] ?? ''), ['running', 'ready_to_retire'], true)) {
                throw new RuntimeException('No active Gallery key rotation is available.');
            }
            if ($galleryKeys->activeKeyId() !== ($current['to_key_id'] ?? null)) {
                throw new RuntimeException('The target Gallery key is not active.');
            }
            $fromKeyId = (string)$current['from_key_id'];
            $references = $galleryObjects->keyReferenceInventory($galleryKeys->legacyKeyId());
            $knownKeyIds = $galleryKeys->keyIds();
            foreach (array_keys($references) as $referencedKeyId) {
                if (!in_array($referencedKeyId, $knownKeyIds, true)) {
                    throw new RuntimeException('Gallery object inventory contains a reference to an unknown encryption key.');
                }
            }
            if (($references[$fromKeyId] ?? 0) !== 0) {
                throw new RuntimeException('Gallery key rotation is not complete. Some objects or pending uploads still reference the old key.');
            }
            if (($current['status'] ?? '') === 'running') {
                return $rotationJournal->markReadyToRetire((string)$current['id']);
            }
            if ((int)($current['retire_after'] ?? PHP_INT_MAX) > time()) {
                throw new RuntimeException('The 24-hour Gallery key rollback window has not expired yet. You can still abort this rotation.');
            }
            if (in_array($fromKeyId, $galleryKeys->keyIds(), true)) {
                $galleryKeys->retireWrappingKey($fromKeyId, ['complete' => true, 'references' => $references]);
            }
            return $rotationJournal->complete((string)$current['id']);
        });
        unset($_SESSION['gallery_passkey_verified_credential'], $_SESSION['gallery_passkey_verified_at']);
        gallery_passkey_json(['status' => 'ok', 'rotation' => $rotation]);
    }

    if ($action === 'add_wrapping_key') {
        $verification = gallery_passkey_consume_verified();
        $verifiedId = $verification['credential_id'];
        $verifiedAt = $verification['verified_at'];
        if ($verifiedId === '' || $verifiedAt < time() - 180
            || $galleryKeys->credentialEnvelope($verifiedId) === null) {
            throw new RuntimeException('Verify an enrolled Gallery passkey before adding an encryption key.');
        }
        $keyId = (string)($request['keyId'] ?? '');
        $updated = GalleryRotationLock::synchronized($dataDirectory, function () use ($galleryKeys, $rotationJournal, $keyId, $request, $verifiedId): array {
            if ($galleryKeys->credentialEnvelope($verifiedId) === null) throw new RuntimeException('The verified passkey is no longer enrolled for Gallery management.');
            $rotation = $rotationJournal->current();
            if (is_array($rotation) && in_array(($rotation['status'] ?? ''), ['running', 'ready_to_retire'], true)) {
                throw new RuntimeException('A Gallery wrapping key cannot be added while rotation is active or awaiting retirement.');
            }
            if ($galleryKeys->activeKeyId() === null) {
                $galleryKeys->migrateToKeyring('gk_' . bin2hex(random_bytes(16)));
            }
            $galleryKeys->addWrappingKey(
                $keyId,
                (array)($request['publicKey'] ?? []),
                (array)($request['privateKeyEnvelope'] ?? [])
            );
            return [
                'activeKeyId' => $galleryKeys->activeKeyId(),
                'keyIds' => $galleryKeys->keyIds(),
                'keyring' => gallery_passkey_keyring_payload($galleryKeys),
            ];
        });
        unset($_SESSION['gallery_passkey_verified_credential'], $_SESSION['gallery_passkey_verified_at']);
        gallery_passkey_json(['status' => 'ok'] + $updated);
    }

    if ($action === 'remove_credential') {
        $verification = gallery_passkey_consume_verified();
        $verifiedId = $verification['credential_id'];
        $verifiedAt = $verification['verified_at'];
        $targetId = (string)($request['credentialId'] ?? '');
        if ($verifiedId === '' || $verifiedAt < time() - 180
            || $targetId === '' || $verifiedId === $targetId) {
            throw new RuntimeException('Verify a different enrolled Gallery passkey before removing this device.');
        }
        GalleryRotationLock::synchronized($dataDirectory, function () use ($galleryKeys, $rotationJournal, $verifiedId, $targetId): void {
            $rotation = $rotationJournal->current();
            if (is_array($rotation) && in_array(($rotation['status'] ?? ''), ['running', 'ready_to_retire'], true)) {
                throw new RuntimeException('A Gallery device cannot be removed while key rotation is active or awaiting retirement.');
            }
            // Re-check both enrollments while holding the same transaction lock
            // used by rotation and keyring mutations. The pre-lock checks above
            // are only an early rejection, not an authorization boundary.
            if ($galleryKeys->credentialEnvelope($verifiedId) === null) {
                throw new RuntimeException('The verified passkey is not enrolled for Gallery management.');
            }
            if ($galleryKeys->credentialEnvelope($targetId) === null) {
                throw new RuntimeException('That device is not enrolled for Gallery.');
            }
            // This removes only the Gallery-wrapped root-key envelope. The account's
            // WebAuthn login credential remains registered and is not deleted.
            $galleryKeys->removeCredentialEnvelope($targetId);
        });
        unset($_SESSION['gallery_passkey_verified_credential'], $_SESSION['gallery_passkey_verified_at']);
        gallery_passkey_json(['status' => 'ok']);
    }

    throw new RuntimeException('Unknown Gallery passkey operation.');
} catch (Throwable $exception) {
    error_log('SentryIQ Gallery passkey operation failed: ' . $exception::class);
    gallery_passkey_json(['status' => 'error', 'message' => $exception->getMessage()], 400);
}
