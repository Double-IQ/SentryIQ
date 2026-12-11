<?php

declare(strict_types=1);

function vaultTransactionAssert(bool $condition, string $message): void
{
    if (!$condition) throw new RuntimeException($message);
}

$root = sys_get_temp_dir() . '/sentryiq-vault-transaction-' . bin2hex(random_bytes(8));
$runtime = $root . '/runtime';
$data = $root . '/data';
if (!mkdir($root, 0700) || !mkdir($runtime, 0700) || !mkdir($data, 0700)) {
    throw new RuntimeException('Unable to create isolated Vault transaction fixture.');
}
chmod($root, 0700);
chmod($runtime, 0700);
chmod($data, 0700);

try {
    foreach (['vault_engine.php', 'VaultKdfPolicy.php'] as $file) {
        $source = dirname(__DIR__) . '/private_data/' . $file;
        if (!copy($source, $runtime . '/' . $file)) throw new RuntimeException('Unable to stage Vault runtime.');
        chmod($runtime . '/' . $file, 0600);
    }
    $config = "<?php\nreturn ['data_dir' => " . var_export($data, true) . "];\n";
    file_put_contents($runtime . '/sentryiq_config.php', $config, LOCK_EX);
    chmod($runtime . '/sentryiq_config.php', 0600);
    require $runtime . '/vault_engine.php';

    $password = 'transaction-test-password';
    vaultTransactionAssert(vault_initialize($password, [
        ['type'=>'system_config','app_username'=>'owner','2fa_email'=>'owner@example.test','documents_root_salt'=>str_repeat('A',43),'documents_root_key_id'=>'docs-root-key-01'],
        ['id'=>'initial','label'=>'Initial','password'=>'one'],
    ]), 'Vault fixture initialization must succeed.');

    $unlocked = vault_unlock($password);
    vaultTransactionAssert(is_array($unlocked) && strlen($unlocked['key']) === 32, 'Vault fixture must unlock.');
    $_SESSION = ['master_key'=>$unlocked['key']];

    vaultTransactionAssert(vault_add_recovery_wrapper($unlocked['key'], str_repeat('A', 64)), 'Recovery wrapper setup must succeed.');
    $snapshotA = load_passwords();
    vaultTransactionAssert(is_array($snapshotA), 'First record snapshot must load.');
    $revisionA = $GLOBALS['SENTRYIQ_VAULT_READ_REVISION'];
    $snapshotB = load_passwords();
    vaultTransactionAssert(is_array($snapshotB), 'Second record snapshot must load.');
    $revisionB = $GLOBALS['SENTRYIQ_VAULT_READ_REVISION'];
    vaultTransactionAssert(hash_equals($revisionA, $revisionB), 'Unchanged snapshots must share a revision.');

    $snapshotA[] = ['id'=>'writer-a','label'=>'Writer A','password'=>'alpha'];
    vaultTransactionAssert(vault_write_encrypted_records($snapshotA, $unlocked['key'], $unlocked['kdf']), 'First writer must commit.');

    // Simulate a second request attempting to commit a snapshot loaded before A.
    $GLOBALS['SENTRYIQ_VAULT_READ_REVISION'] = $revisionB;
    $snapshotB[] = ['id'=>'writer-b','label'=>'Writer B','password'=>'beta'];
    vaultTransactionAssert(!vault_write_encrypted_records($snapshotB, $unlocked['key'], $unlocked['kdf']), 'A stale writer must be rejected.');

    $final = load_passwords();
    vaultTransactionAssert(is_array($final), 'Final records must remain readable.');
    $ids = array_column($final, 'id');
    vaultTransactionAssert(in_array('writer-a', $ids, true), 'Committed writer A update must remain present.');
    vaultTransactionAssert(!in_array('writer-b', $ids, true), 'Stale writer B update must not overwrite committed data.');
    $systemConfig = array_values(array_filter($final, static fn(array $record): bool => ($record['type'] ?? '') === 'system_config'))[0] ?? [];
    vaultTransactionAssert(($systemConfig['documents_root_salt'] ?? '') === str_repeat('A', 43), 'Legacy record normalization must preserve Documents root salt metadata.');
    vaultTransactionAssert(($systemConfig['documents_root_key_id'] ?? '') === 'docs-root-key-01', 'Legacy record normalization must preserve Documents root-key ID metadata.');

    $stored = vault_read_envelope();
    vaultTransactionAssert(is_array($stored['envelope']['recovery_wrap'] ?? null), 'Record writes must preserve the recovery wrapper.');
    vaultTransactionAssert(hash_equals($unlocked['key'], (string)vault_unwrap_vmk_with_recovery_key($stored['envelope'], str_repeat('A', 64))), 'The preserved recovery wrapper must still unwrap the original VMK.');

    echo "Vault record transaction tests passed.\n";
} finally {
    foreach (glob($data . '/.*') ?: [] as $path) if (is_file($path) && !is_link($path)) @unlink($path);
    foreach (glob($data . '/*') ?: [] as $path) if (is_file($path) && !is_link($path)) @unlink($path);
    @rmdir($data);
    foreach (glob($runtime . '/*') ?: [] as $path) if (is_file($path) && !is_link($path)) @unlink($path);
    @rmdir($runtime);
    @rmdir($root);
}
