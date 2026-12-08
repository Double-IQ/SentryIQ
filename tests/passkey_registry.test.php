<?php

declare(strict_types=1);

require_once __DIR__ . '/../app/Auth/PasskeyRegistry.php';

use SentryIQ\Auth\PasskeyRegistry;

function passkeyRegistryAssert(bool $condition, string $message): void
{
    if (!$condition) throw new RuntimeException($message);
}

function passkeyRegistryReject(array $data, string $message): void
{
    try {
        PasskeyRegistry::validate($data);
    } catch (RuntimeException) {
        return;
    }
    throw new RuntimeException($message);
}

$id = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
$keyPair = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
$keyDetails = openssl_pkey_get_details($keyPair);
if (!is_array($keyDetails) || !is_string($keyDetails['key'] ?? null)) throw new RuntimeException('Unable to prepare valid P-256 public key fixture.');
$publicKey = rtrim(strtr(base64_encode($keyDetails['key']), '+/', '-_'), '=');
$registry = [
    'version' => 1,
    'prf_salt' => rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '='),
    'credentials' => [[
        'credential_id' => $id,
        'public_key' => $publicKey,
        'username' => 'owner-test',
        'wrap' => [
            'nonce' => rtrim(strtr(base64_encode(random_bytes(12)), '+/', '-_'), '='),
            'tag' => rtrim(strtr(base64_encode(random_bytes(16)), '+/', '-_'), '='),
            'ciphertext' => rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '='),
        ],
        'sign_count' => 0,
        'created_at' => time(),
    ]],
];
passkeyRegistryAssert(PasskeyRegistry::validate($registry) === $registry, 'Valid registry must pass.');
$nonCanonicalSalt = $registry;
$alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
$lastIndex = strpos($alphabet, substr($nonCanonicalSalt['prf_salt'], -1));
$aliasIndex = ($lastIndex & 60) | (($lastIndex + 1) & 3);
$nonCanonicalSalt['prf_salt'] = substr($nonCanonicalSalt['prf_salt'], 0, -1) . $alphabet[$aliasIndex];
passkeyRegistryReject($nonCanonicalSalt, 'Non-canonical base64url PRF salt must be rejected.');
passkeyRegistryAssert(PasskeyRegistry::boundedString(['action'=>'login'], 'action', 32) === 'login', 'Valid passkey request strings should pass.');
passkeyRegistryAssert(PasskeyRegistry::boundedString(['action'=>['login']], 'action', 32) === false, 'Array-shaped passkey request fields must be rejected.');
passkeyRegistryAssert(PasskeyRegistry::boundedString(['action'=>str_repeat('x', 33)], 'action', 32) === false, 'Oversized passkey request fields must be rejected.');
$lockPath = sys_get_temp_dir() . '/sentryiq-passkey-lock-' . bin2hex(random_bytes(8));
$lockHandle = PasskeyRegistry::acquireLock($lockPath);
passkeyRegistryAssert(is_resource($lockHandle), 'Registry lock should return a locked file handle.');
passkeyRegistryAssert(((int)fileperms($lockPath) & 0077) === 0, 'Registry lock must be owner-only.');
flock($lockHandle, LOCK_UN);
fclose($lockHandle);
unlink($lockPath);
$lockTarget = $lockPath . '.target';
file_put_contents($lockTarget, 'outside');
if (symlink($lockTarget, $lockPath)) {
    $lockSymlinkRejected = false;
    try { PasskeyRegistry::acquireLock($lockPath); } catch (RuntimeException) { $lockSymlinkRejected = true; }
    passkeyRegistryAssert($lockSymlinkRejected, 'Symlinked registry lock must fail closed.');
    unlink($lockPath);
}
if (is_file($lockPath)) unlink($lockPath);
if (is_file($lockTarget)) unlink($lockTarget);
PasskeyRegistry::assertRegistrationSalt(false, str_repeat('s', 32), false);
PasskeyRegistry::assertRegistrationSalt(str_repeat('s', 32), str_repeat('s', 32), true);
$staleSaltRejected = false;
try {
    PasskeyRegistry::assertRegistrationSalt(str_repeat('a', 32), str_repeat('b', 32), true);
} catch (RuntimeException) {
    $staleSaltRejected = true;
}
passkeyRegistryAssert($staleSaltRejected, 'A stale registration ceremony must not rotate the salt wrapping existing vault keys.');
passkeyRegistryAssert(PasskeyRegistry::decode(json_encode($registry, JSON_THROW_ON_ERROR)) === $registry, 'Valid JSON registry must decode.');
$registryPath = sys_get_temp_dir() . '/sentryiq-passkey-registry-' . bin2hex(random_bytes(8));
$outsidePath = $registryPath . '.outside';
file_put_contents($outsidePath, json_encode($registry, JSON_THROW_ON_ERROR));
try {
    passkeyRegistryAssert(PasskeyRegistry::readFile($registryPath) === [], 'Missing registry should be treated as uninitialized.');
    file_put_contents($registryPath, json_encode($registry, JSON_THROW_ON_ERROR));
    chmod($registryPath, 0600);
    passkeyRegistryAssert(PasskeyRegistry::readFile($registryPath) === $registry, 'Valid registry file should load safely.');
    chmod($registryPath, 0644);
    $permsRejected = false;
    try { PasskeyRegistry::readFile($registryPath); } catch (RuntimeException) { $permsRejected = true; }
    passkeyRegistryAssert($permsRejected, 'Group/world-readable passkey registry must fail closed.');
    chmod($registryPath, 0600);
    unlink($registryPath);
    if (symlink($outsidePath, $registryPath)) {
        $symlinkRejected = false;
        try {
            PasskeyRegistry::readFile($registryPath);
        } catch (RuntimeException) {
            $symlinkRejected = true;
        }
        passkeyRegistryAssert($symlinkRejected, 'Symlinked registry file must fail closed.');
    }
} finally {
    if (is_link($registryPath) || is_file($registryPath)) unlink($registryPath);
    if (is_file($outsidePath)) unlink($outsidePath);
}
passkeyRegistryReject(['version'=>1,'prf_salt'=>$registry['prf_salt'],'credentials'=>array_fill(0,51,$registry['credentials'][0])], 'More than 50 passkeys must be rejected.');
$duplicate = $registry;
$duplicate['credentials'][] = $registry['credentials'][0];
passkeyRegistryReject($duplicate, 'Duplicate credential IDs must be rejected.');
$badEnvelope = $registry;
$badEnvelope['credentials'][0]['wrap']['nonce'] = 'short';
passkeyRegistryReject($badEnvelope, 'Invalid AES-GCM nonce length must be rejected.');
$badKey = $registry;
$badKey['credentials'][0]['public_key'] = rtrim(strtr(base64_encode(random_bytes(91)), '+/', '-_'), '=');
passkeyRegistryReject($badKey, 'Malformed public keys must be rejected.');
$badSchema = $registry;
$badSchema['unexpected'] = true;
passkeyRegistryReject($badSchema, 'Unknown registry fields must be rejected.');
try {
    PasskeyRegistry::decode(str_repeat('x', PasskeyRegistry::MAX_FILE_BYTES + 1));
} catch (RuntimeException) {
    echo "Passkey registry validation tests passed.\n";
    exit(0);
}
throw new RuntimeException('Oversized registry JSON must be rejected.');
