<?php

declare(strict_types=1);

require_once __DIR__ . '/security_bootstrap.php';
sentryiq_security_bootstrap();
$dataDirectory = sentryiq_data_dir();
if ($dataDirectory === '' || !is_dir($dataDirectory) || !is_file($dataDirectory . '/vault_engine.php') || is_link($dataDirectory . '/vault_engine.php')) {
    header('Location: first_run.php');
    exit;
}
// Upgrade existing Vaults once: the browser-proof verifier did not exist in
// older installations, so the owner must complete the legacy password/recovery
// and email-2FA bridge before the browser-only unlock can be enabled.
if (!is_file($dataDirectory . '/passwords.enc') && ($_SESSION['first_run_setup_pending'] ?? false) === true) {
    header('Location: vault_browser_setup.php', true, 302);
    exit;
}
if (!is_file($dataDirectory . '/passwords.enc') || is_link($dataDirectory . '/passwords.enc')) {
    http_response_code(503);
    exit('The existing Vault data file is unavailable. First-run setup or administrator recovery is required.');
}
$browserVerifier = $dataDirectory . '/vault_browser_auth_verifier.bin';
if (!file_exists($browserVerifier) && !is_link($browserVerifier)) {
    header('Location: index.php?browser_auth_migration=1', true, 302);
    exit;
}
$csrf = sentryiq_csrf_token();
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta name="csrf-token" content="<?php echo htmlspecialchars($csrf, ENT_QUOTES, 'UTF-8'); ?>">
<meta name="sentryiq-vault-auth-mode" content="browser-vmk-proof">
<title>SentryIQ — Browser Vault Unlock</title>
<link rel="stylesheet" href="assets/css/sentryiq.css">
</head>
<body>
<main class="box" id="browser-vault-shell">
    <img class="sentryiq-brand-banner" src="assets/images/sentryiq-logo-wide.webp" width="1952" height="588" alt="SentryIQ">
    <h2>🔐 Browser Vault Unlock</h2>
    <p>Your Vault Master Key is unwrapped and record data is decrypted in this browser. The VMK is not posted to PHP or stored in the PHP session.</p>
    <p id="browser-vault-status" role="status" aria-live="polite">Ready to unlock.</p>

    <section id="browser-vault-unlock">
        <form id="browser-vault-password-form" autocomplete="off">
            <div class="form-group">
                <label for="browser-vault-password">Master Vault Password</label>
                <input id="browser-vault-password" type="password" class="input-field" maxlength="4096" autocomplete="current-password" required>
            </div>
            <button type="submit" class="btn btn-primary">Unlock in Browser</button>
            <button type="button" id="browser-vault-passkey" class="btn">Unlock with Passkey</button>
        </form>
        <p><button type="button" id="browser-vault-recovery-toggle" class="btn">Use Recovery Key</button></p>
        <form id="browser-vault-recovery-form" autocomplete="off" hidden>
            <div class="form-group">
                <label for="browser-vault-recovery">64-Character Recovery Key</label>
                <input id="browser-vault-recovery" type="text" class="input-field" maxlength="256" autocapitalize="characters" spellcheck="false" autocomplete="off" required>
            </div>
            <button type="submit" class="btn btn-primary">Recover in Browser</button>
        </form>
        <form id="browser-vault-2fa-form" autocomplete="off" hidden>
            <p>A six-digit verification code has been sent to the server-configured security address.</p>
            <div class="form-group">
                <label for="browser-vault-2fa-code">Verification Code</label>
                <input id="browser-vault-2fa-code" type="text" class="input-field" maxlength="6" inputmode="numeric" pattern="[0-9]{6}" autocomplete="one-time-code" required>
            </div>
            <button type="submit" class="btn btn-primary">Verify &amp; Open Vault</button>
        </form>
    </section>

    <section id="browser-vault-dashboard" hidden>
<p><button type="button" id="browser-vault-register-passkey" class="btn">Register Passkey for Future Unlocks</button></p>
        <p><a class="btn" href="passkeys.php">Manage Registered Passkeys</a></p>
        <p><button type="button" id="browser-vault-open-gallery" class="btn">Open Secure Gallery</button></p>
        <h3>Encrypted Documents</h3>
        <form id="browser-vault-document-upload" autocomplete="off">
            <div class="form-group"><label for="browser-vault-document-file">Choose a document</label><input id="browser-vault-document-file" type="file" required></div>
            <button type="submit" class="btn btn-primary">Encrypt &amp; Upload</button>
        </form>
        <div id="browser-vault-document-list"></div>
        <h3>Legacy Documents — Encrypt &amp; Migrate</h3>
        <p>These older files are still stored in plaintext on the server. Migrate them to browser-encrypted storage, then the old server copy is removed from the active document index and storage path.</p>
        <div id="browser-vault-legacy-document-list"></div>
        <iframe id="browser-vault-gallery-frame" class="browser-vault-gallery-frame" title="SentryIQ Secure Gallery" hidden></iframe>
        <h3>Vault Records</h3>
        <div class="form-group"><label for="browser-vault-record-search">Search</label><input id="browser-vault-record-search" class="input-field" maxlength="256" placeholder="Search labels, usernames, URLs, notes"></div>
        <div class="form-group"><label for="browser-vault-record-category-filter">Category</label><select id="browser-vault-record-category-filter" class="input-field"><option value="">All categories</option></select></div>
        <div class="form-group"><label for="browser-vault-record-folder-filter">Folder</label><select id="browser-vault-record-folder-filter" class="input-field"><option value="">All folders</option></select></div>
        <div id="browser-vault-record-list"></div>
        <h3 id="browser-vault-record-form-heading">Add Record</h3>
        <form id="browser-vault-record-form" autocomplete="off">
            <input type="hidden" id="browser-vault-record-id">
            <div class="form-group"><label for="browser-vault-record-label">Label</label><input id="browser-vault-record-label" class="input-field" maxlength="256" required></div>
            <div class="form-group"><label for="browser-vault-record-type">Record Type</label><select id="browser-vault-record-type" class="input-field"><option value="password">Credential</option><option value="secure_note">Secure Note</option></select></div>
            <div class="form-group"><label for="browser-vault-record-username">Username</label><input id="browser-vault-record-username" class="input-field" maxlength="1024"></div>
            <div class="form-group"><label for="browser-vault-record-password">Password / Secret</label><input id="browser-vault-record-password" type="password" class="input-field" maxlength="4096"></div>
            <button type="button" id="browser-vault-generate-password" class="btn">Generate Password</button>
            <div class="form-group"><label for="browser-vault-record-url">URL</label><input id="browser-vault-record-url" type="url" class="input-field" maxlength="2048"></div>
            <div class="form-group"><label for="browser-vault-record-category">Category</label><input id="browser-vault-record-category" class="input-field" maxlength="128"></div>
            <div class="form-group"><label for="browser-vault-record-folder">Folder</label><input id="browser-vault-record-folder" class="input-field" maxlength="128"></div>
            <div class="form-group"><label for="browser-vault-record-notes">Notes</label><textarea id="browser-vault-record-notes" class="input-field" maxlength="12000"></textarea></div>
            <button type="submit" class="btn btn-primary">Save Encrypted Record</button>
            <button type="button" id="browser-vault-record-cancel" class="btn" hidden>Cancel Edit</button>
        </form>
        <h3>Vault Settings</h3>
        <form id="browser-vault-settings-form" autocomplete="off">
            <div class="form-group"><label for="browser-vault-settings-username">Account Username</label><input id="browser-vault-settings-username" class="input-field" maxlength="128" required></div>
            <div class="form-group"><label for="browser-vault-settings-email">Profile / legacy 2FA email</label><input id="browser-vault-settings-email" type="email" class="input-field" maxlength="254" required><small>Browser-only unlock codes go to the server-configured security address, not this encrypted profile field.</small></div>
            <button type="submit" class="btn btn-primary">Save Encrypted Settings</button>
        </form>
        <p><button type="button" id="browser-vault-lock" class="btn">🔒 Lock Vault</button></p>
    </section>
</main>

<script src="assets/vendor/libsodium.js-0.8.4-sumo.js"></script>
<script src="assets/js/vault_argon2id_adapter.js"></script>
<script src="assets/js/vault_client_key.js"></script>
<script src="assets/js/passkey_client_key.js"></script>
<script src="assets/js/vault_records_crypto.js"></script>
<script src="assets/js/vault_key_session.js"></script>
<script src="assets/js/vault_browser_auth.js"></script>
<script src="assets/js/vault_browser_controller.js"></script>
<script src="assets/js/vault_browser_login.js"></script>
<script src="assets/js/vault_browser_login_ui.js"></script>
<script src="assets/js/documents_crypto.js"></script>
<script src="assets/js/documents_ciphertext_client.js"></script>
<script src="assets/js/documents_browser_ui.js"></script>
</body>
</html>
