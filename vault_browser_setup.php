<?php

declare(strict_types=1);

require_once __DIR__ . '/security_bootstrap.php';
sentryiq_security_bootstrap();

if (($_SESSION['first_run_setup_pending'] ?? false) !== true) {
    header('Location: vault_browser_login.php', true, 302);
    exit;
}
$dataDirectory = sentryiq_data_dir();
if ($dataDirectory === '' || !is_dir($dataDirectory) || is_link($dataDirectory)
    || !is_file($dataDirectory . '/vault_engine.php')
    || is_file($dataDirectory . '/passwords.enc')) {
    http_response_code(404);
    exit('First-run browser setup is unavailable.');
}
$username = (string)($_SESSION['first_run_setup_username'] ?? '');
$email = (string)($_SESSION['first_run_setup_email'] ?? '');
$csrf = sentryiq_csrf_token();
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta name="csrf-token" content="<?php echo htmlspecialchars($csrf, ENT_QUOTES, 'UTF-8'); ?>">
<meta name="referrer" content="same-origin">
<title>SentryIQ Browser Vault Setup</title>
<link rel="stylesheet" href="assets/css/sentryiq.css">
</head>
<body>
<main class="box" id="browser-vault-setup" data-username="<?php echo htmlspecialchars($username, ENT_QUOTES, 'UTF-8'); ?>" data-email="<?php echo htmlspecialchars($email, ENT_QUOTES, 'UTF-8'); ?>">
    <h1>SentryIQ Secure Vault Setup</h1>
    <p>Your master password, recovery key, Vault Master Key and encryption are created in this browser. PHP receives only encrypted Vault data and a one-way authentication verifier.</p>
    <form id="browser-vault-setup-form" autocomplete="off">
        <div class="form-group">
            <label for="setup-master-password">Master Vault Password</label>
            <input id="setup-master-password" type="password" minlength="12" maxlength="4096" autocomplete="new-password" required>
        </div>
        <div class="form-group">
            <label for="setup-master-password-confirm">Confirm Master Vault Password</label>
            <input id="setup-master-password-confirm" type="password" minlength="12" maxlength="4096" autocomplete="new-password" required>
        </div>
        <button type="submit" id="setup-prepare" class="btn btn-primary">Create Encrypted Vault in This Browser</button>
    </form>
    <section id="setup-recovery-panel" hidden>
        <h2>Your Recovery Key</h2>
        <p>Save this key somewhere secure. It is shown only in this browser and is not sent to SentryIQ.</p>
        <p id="setup-recovery-key" class="recovery-key" aria-live="polite"></p>
        <button type="button" id="setup-copy-recovery" class="btn">Copy Recovery Key</button>
        <label class="form-group"><input type="checkbox" id="setup-recovery-saved"> I have safely saved my recovery key.</label>
        <button type="button" id="setup-finish" class="btn btn-primary" disabled>Finish Secure Setup</button>
    </section>
    <p id="setup-status" role="status" aria-live="polite"></p>
</main>
<script src="assets/vendor/libsodium.js-0.8.4-sumo.js"></script>
<script src="assets/js/vault_argon2id_adapter.js"></script>
<script src="assets/js/vault_client_key.js"></script>
<script src="assets/js/vault_records_crypto.js"></script>
<script src="assets/js/vault_browser_auth.js"></script>
<script src="assets/js/vault_browser_setup.js"></script>
</body>
</html>
