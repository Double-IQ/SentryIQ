<?php

declare(strict_types=1);

require_once __DIR__ . '/security_bootstrap.php';
require_once __DIR__ . '/app/Security/FirstRunPath.php';
require_once __DIR__ . '/app/Security/FirstRunInput.php';
sentryiq_security_bootstrap();

$dataDirectory = sentryiq_data_dir();
if ($dataDirectory === '' || !is_dir($dataDirectory) || is_link($dataDirectory)
    || !is_file($dataDirectory . '/vault_engine.php')) {
    http_response_code(404);
    exit('First-run browser setup is unavailable.');
}
require_once $dataDirectory . '/vault_engine.php';
$vaultFile = $dataDirectory . '/passwords.enc';
$verifierFile = vault_browser_auth_verifier_path();
if (is_link($vaultFile) || is_link($verifierFile)) {
    http_response_code(404);
    exit('First-run browser setup is unavailable.');
}
if (is_file($vaultFile) && is_file($verifierFile)) {
    header('Location: vault_browser_login.php', true, 302);
    exit;
}

$setupError = '';
if (($_SESSION['first_run_setup_pending'] ?? false) !== true
    && $_SERVER['REQUEST_METHOD'] === 'POST'
    && isset($_POST['resume_browser_setup'])) {
    sentryiq_require_csrf();
    $providedInput = \\SentryIQ\\Security\\FirstRunInput::boundedString($_POST, 'setup_install_token', 128);
    $providedToken = $providedInput === false ? '' : $providedInput;
    $configuredToken = sentryiq_first_run_configured_install_token();
    $privateConfigFile = $dataDirectory . '/sentryiq_config.php';
    $privateConfig = [];
    if (is_file($privateConfigFile) && !is_link($privateConfigFile) && is_readable($privateConfigFile)) {
        try { $loaded = require $privateConfigFile; if (is_array($loaded)) $privateConfig = $loaded; } catch (Throwable) { $privateConfig = []; }
    }
    $username = trim((string)($privateConfig['username'] ?? ''));
    $email = trim((string)($privateConfig['two_fa_email'] ?? ''));
    if ($configuredToken === '' || !sentryiq_first_run_install_token_is_valid($providedToken, $configuredToken)) {
        $setupError = 'The owner installation token is invalid.';
    } elseif (!preg_match('/^[A-Za-z0-9._-]{2,64}$/', $username) || !filter_var($email, FILTER_VALIDATE_EMAIL)) {
        $setupError = 'The private installation profile is unavailable.';
    } elseif (!session_regenerate_id(true)) {
        $setupError = 'Unable to rotate the setup session. Reload and try again.';
    } else {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
        $_SESSION['first_run_setup_pending'] = true;
        $_SESSION['first_run_setup_username'] = $username;
        $_SESSION['first_run_setup_email'] = $email;
        header('Location: vault_browser_setup.php', true, 302);
        exit;
    }
}

$pending = ($_SESSION['first_run_setup_pending'] ?? false) === true;
$csrf = sentryiq_csrf_token();
if (!$pending) {
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta name="csrf-token" content="<?php echo htmlspecialchars($csrf, ENT_QUOTES, 'UTF-8'); ?>">
<title>Resume SentryIQ Secure Setup</title>
<link rel="stylesheet" href="assets/css/sentryiq.css">
</head>
<body>
<main class="box">
    <h1>Resume Secure Vault Setup</h1>
    <?php if ($setupError !== ''): ?><p class="error"><?php echo htmlspecialchars($setupError, ENT_QUOTES, 'UTF-8'); ?></p><?php endif; ?>
    <p>The private runtime is prepared, but the browser-encrypted Vault has not yet been created. Enter the owner installation token to resume.</p>
    <form method="POST" autocomplete="off">
        <input type="hidden" name="csrf_token" value="<?php echo htmlspecialchars($csrf, ENT_QUOTES, 'UTF-8'); ?>">
        <label for="setup-install-token">Owner Installation Token</label>
        <input id="setup-install-token" type="password" name="setup_install_token" maxlength="128" autocomplete="off" required>
        <button type="submit" name="resume_browser_setup" class="btn btn-primary">Resume Browser Setup</button>
    </form>
</main>
</body>
</html>
<?php
    exit;
}
$username = (string)($_SESSION['first_run_setup_username'] ?? '');
$email = (string)($_SESSION['first_run_setup_email'] ?? '');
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
