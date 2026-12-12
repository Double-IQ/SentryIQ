<?php

declare(strict_types=1);

$root = sys_get_temp_dir() . '/sentryiq-browser-auth-' . bin2hex(random_bytes(8));
$runtime = $root . '/runtime';
$data = $root . '/data';
if (!mkdir($root, 0700) || !mkdir($runtime, 0700) || !mkdir($data, 0700)) {
    throw new RuntimeException('Unable to create browser authentication verifier fixture.');
}
chmod($root, 0700); chmod($runtime, 0700); chmod($data, 0700);

try {
    foreach (['vault_engine.php', 'VaultKdfPolicy.php'] as $file) {
        $source = dirname(__DIR__) . '/private_data/' . $file;
        if (!copy($source, $runtime . '/' . $file)) throw new RuntimeException('Unable to stage Vault runtime.');
        chmod($runtime . '/' . $file, 0600);
    }
    file_put_contents($runtime . '/sentryiq_config.php', "<?php\nreturn ['data_dir' => " . var_export($data, true) . "];\n", LOCK_EX);
    chmod($runtime . '/sentryiq_config.php', 0600);
    require $runtime . '/vault_engine.php';

    $vectorKey = implode('', array_map('chr', range(0, 31)));
    $vectorChallenge = implode('', array_map('chr', range(32, 63)));
    $vectorVerifier = vault_browser_auth_derive_verifier($vectorKey);
    $vectorProof = hash_hmac('sha256', $vectorChallenge, $vectorVerifier, true);
    $encodeVector = static fn(string $value): string => rtrim(strtr(base64_encode($value), '+/', '-_'), '=');
    if ($encodeVector($vectorVerifier) !== 'x_7D2JS8Zkzwi5DdHNenE0iHZbpES2RtAbxKz6F-zIo'
        || $encodeVector($vectorProof) !== 'jeZUc8lOEUYM-ytyNQsfKK86N_-w4guXtPcu5Bduxw0') {
        throw new RuntimeException('PHP browser-auth HKDF/HMAC interoperability vector changed.');
    }

    $password = 'browser-auth-test-password';
    if (!vault_initialize($password, [['id'=>'fixture','label'=>'Verifier fixture']])) {
        throw new RuntimeException('Vault fixture initialization and verifier provisioning must succeed.');
    }
    $unlocked = vault_unlock($password);
    if (!is_array($unlocked) || strlen($unlocked['key']) !== 32) throw new RuntimeException('Vault fixture must unlock.');
    // Simulate an existing pre-browser-auth Vault: its encrypted data exists,
    // but the verifier file has not yet been provisioned. The authenticated
    // legacy unlock must be able to backfill exactly the VMK-derived verifier.
    $path = vault_browser_auth_verifier_path();
    if (!is_file($path) || !@unlink($path) || is_file($path)) {
        throw new RuntimeException('Unable to simulate a legacy Vault without a browser verifier.');
    }
    if (!vault_browser_auth_ensure_verifier($unlocked['key'])) {
        throw new RuntimeException('A successfully unlocked legacy Vault must backfill its browser verifier.');
    }

    $challenge = random_bytes(32);
    $verifier = vault_browser_auth_derive_verifier($unlocked['key']);
    $proof = hash_hmac('sha256', $challenge, $verifier, true);
    if (!vault_browser_auth_verify_proof($challenge, $proof)) throw new RuntimeException('Valid browser VMK proof must be accepted.');
    if (vault_browser_auth_verify_proof($challenge, random_bytes(32))) throw new RuntimeException('Invalid browser VMK proof must be rejected.');
    if (vault_browser_auth_verify_proof(random_bytes(32), $proof)) throw new RuntimeException('Proof must bind to its one-time challenge.');

    $path = vault_browser_auth_verifier_path();
    $stored = file_get_contents($path);
    if (!is_string($stored) || strlen($stored) !== 32 || !hash_equals($verifier, $stored)) {
        throw new RuntimeException('Browser verifier must be exactly the derived 32-byte authentication verifier.');
    }
    if (((fileperms($path) ?: 0) & 0077) !== 0) throw new RuntimeException('Browser verifier file must be owner-only.');

    echo "Browser Vault authentication verifier tests passed.\\n";
} finally {
    foreach (glob($data . '/.*') ?: [] as $path) if (is_file($path) && !is_link($path)) @unlink($path);
    foreach (glob($data . '/*') ?: [] as $path) if (is_file($path) && !is_link($path)) @unlink($path);
    @rmdir($data);
    foreach (glob($runtime . '/*') ?: [] as $path) if (is_file($path) && !is_link($path)) @unlink($path);
    @rmdir($runtime);
    @rmdir($root);
}
