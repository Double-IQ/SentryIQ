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
$publicKey = rtrim(strtr(base64_encode(random_bytes(91)), '+/', '-_'), '=');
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
passkeyRegistryAssert(PasskeyRegistry::decode(json_encode($registry, JSON_THROW_ON_ERROR)) === $registry, 'Valid JSON registry must decode.');
passkeyRegistryReject(['version'=>1,'prf_salt'=>$registry['prf_salt'],'credentials'=>array_fill(0,51,$registry['credentials'][0])], 'More than 50 passkeys must be rejected.');
$duplicate = $registry;
$duplicate['credentials'][] = $registry['credentials'][0];
passkeyRegistryReject($duplicate, 'Duplicate credential IDs must be rejected.');
$badEnvelope = $registry;
$badEnvelope['credentials'][0]['wrap']['nonce'] = 'short';
passkeyRegistryReject($badEnvelope, 'Invalid AES-GCM nonce length must be rejected.');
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
