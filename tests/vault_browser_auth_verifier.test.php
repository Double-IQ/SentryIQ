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

    $password = 'browser-auth-test-password';
    if (!vault_initialize($password, [['id'=>'fixture','label'=>'Verifier fixture']])) {
        throw new RuntimeException('Vault fixture initialization and verifier provisioning must succeed.');
    }
    $unlocked = vault_unlock($password);
    if (!is_array($unlocked) || strlen($unlocked['key']) !== 32) throw new RuntimeException('Vault fixture must unlock.');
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
