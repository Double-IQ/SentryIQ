<?php

declare(strict_types=1);

$auth = file_get_contents(__DIR__ . '/../api/vault-browser-auth.php');
$bootstrap = file_get_contents(__DIR__ . '/../app/Security/SecurityBootstrap.php');
$vaultApi = file_get_contents(__DIR__ . '/../api/vault-envelope.php');
$documentsApi = file_get_contents(__DIR__ . '/../api/documents-ciphertext.php');
$authFlow = file_get_contents(__DIR__ . '/../app/Auth/AuthFlow.php');
$browserLogin = file_get_contents(__DIR__ . '/../vault_browser_login.php');
$gallerySettings = file_get_contents(__DIR__ . '/../app/Gallery/Settings.php');
$selfTest = file_get_contents(__DIR__ . '/../diagnostics/self_test.php');
foreach ([$auth, $bootstrap, $vaultApi, $documentsApi, $authFlow, $browserLogin, $gallerySettings, $selfTest] as $source) {
    if (!is_string($source)) throw new RuntimeException('Unable to read browser auth contract sources.');
}
function browserAuthContractAssert(bool $condition, string $message): void
{
    if (!$condition) throw new RuntimeException($message);
}

browserAuthContractAssert(str_contains($auth, 'vault_browser_auth_verify_proof($challenge, $proof)'), 'Server must verify the VMK-derived HMAC proof.');
browserAuthContractAssert(str_contains($auth, "'verify-key' => ['action', 'csrf_token', 'proof']"), 'Browser proof requests must contain only the proof and CSRF fields, never a client identity or 2FA destination.');
browserAuthContractAssert(str_contains($auth, "\$privateConfig['two_fa_email']"), 'Browser proof 2FA destination must use the private first-run configuration.');
browserAuthContractAssert(str_contains($auth, 'is_link($privateConfigFile)'), 'Browser proof 2FA configuration must reject symlinked private config files.');
browserAuthContractAssert(str_contains($auth, 'browser_auth_2fa_destination_not_configured'), 'Missing server-side 2FA destination must fail explicitly after valid VMK proof.');
browserAuthContractAssert(str_contains($auth, 'claimCooldown(\'browser_vmk_challenge\''), 'Challenge issuance must be rate-limited.');
browserAuthContractAssert(str_contains($auth, '$_SERVER[\'CONTENT_LENGTH\']') && str_contains($auth, '8192'), 'Browser auth JSON requests must be bounded.');
browserAuthContractAssert(str_contains($auth, 'browser_vmk_pending_code') && str_contains($auth, 'verification_expired'), 'Email 2FA must expire and clear pending codes.');
browserAuthContractAssert(str_contains($auth, 'session_regenerate_id(true)'), 'Successful browser authentication and lock must rotate the session ID.');
browserAuthContractAssert(str_contains($auth, "unset(\$_SESSION['browser_authenticated'], \$_SESSION['auth_mode']"), 'Vault lock must revoke the browser-only server session.');
browserAuthContractAssert(str_contains($auth, '$_SESSION[\'browser_authenticated\'] = true'), 'Successful browser auth must establish a browser-only session marker.');
browserAuthContractAssert(str_contains($auth, 'unset($_SESSION[\'master_key\']'), 'Browser-only authentication must not retain the VMK in the PHP session.');
browserAuthContractAssert(str_contains($bootstrap, 'function sentryiq_require_browser_auth'), 'Ciphertext routes need a separate browser proof auth gate.');
browserAuthContractAssert(str_contains($bootstrap, 'function sentryiq_require_browser_fresh_auth'), 'Sensitive operational actions need a fresh browser-proof authentication gate.');
browserAuthContractAssert(str_contains($bootstrap, "if (\$browserAuthenticated) sentryiq_require_browser_auth();") && str_contains($bootstrap, 'isset($_POST[\'lock_vault\'])'), 'Shared page lock forms must accept browser-authenticated sessions.');
$browserGateStart = strpos($bootstrap, 'function sentryiq_require_browser_auth');
$browserGateEnd = strpos($bootstrap, 'function sentryiq_require_auth', $browserGateStart === false ? 0 : $browserGateStart);
$browserGate = $browserGateStart !== false && $browserGateEnd !== false
    ? substr($bootstrap, $browserGateStart, $browserGateEnd - $browserGateStart)
    : '';
browserAuthContractAssert(str_contains($browserGate, "\$_SESSION['browser_authenticated']") && !str_contains($browserGate, "\$_SESSION['master_key']"), 'Ciphertext APIs must reject legacy server-key-only sessions.');
browserAuthContractAssert(strpos($bootstrap, "\$script = basename") !== false && strpos($bootstrap, "\$script = basename") < strpos($bootstrap, "\$embeddedGalleryRoute ="), 'The Gallery embedding route must be identified before its frame policy is selected.');
browserAuthContractAssert(str_contains($bootstrap, '$hasBrowserAuth'), 'Browser auth sessions must honor idle and absolute session expiry.');
browserAuthContractAssert(str_contains($vaultApi, 'sentryiq_require_browser_auth();'), 'Vault ciphertext endpoint must accept browser-proof sessions.');
browserAuthContractAssert(str_contains($documentsApi, 'sentryiq_require_browser_auth();'), 'Documents ciphertext endpoint must accept browser-proof sessions.');
browserAuthContractAssert(str_contains($gallerySettings, 'sentryiq_require_browser_auth();') && str_contains($gallerySettings, 'sentryiq_require_browser_fresh_auth();'), 'Gallery settings must use browser authentication and require fresh auth for changes.');
browserAuthContractAssert(str_contains($selfTest, "\$_SESSION['browser_authenticated']") && str_contains($selfTest, 'sentryiq_require_browser_auth();') && str_contains($selfTest, 'sentryiq_require_browser_fresh_auth();'), 'Installed self diagnostics must support browser-auth sessions and protect diagnostic writes.');
browserAuthContractAssert(str_contains($bootstrap, "\$_GET['browser_auth_migration']") && str_contains($bootstrap, "\$_SESSION['browser_auth_migration']"), 'Only an explicit session-scoped migration may temporarily reach legacy login for an unprovisioned verifier.');
browserAuthContractAssert(str_contains($bootstrap, "\$browserVaultDataAvailable") && str_contains($bootstrap, "!is_link(\$dataDir . '/passwords.enc')"), 'Legacy migration must require a regular encrypted Vault data file.');
browserAuthContractAssert(str_contains($bootstrap, "|| \$browserAuthMigration") && str_contains($bootstrap, "if (\$browserAuthMigration) \$_SESSION['browser_auth_migration'] = true;"), 'Legacy sessions must be rotated while preserving only the explicit migration intent.');
browserAuthContractAssert(str_contains($browserLogin, "index.php?browser_auth_migration=1"), 'Existing Vaults without a verifier must be routed through the one-time migration.');
browserAuthContractAssert(str_contains($browserLogin, "\$_SESSION['first_run_setup_pending']") && str_contains($browserLogin, "vault_browser_setup.php"), 'First-run setup must bypass the legacy verifier migration.');
browserAuthContractAssert(str_contains($browserLogin, "is_link(\$dataDirectory . '/passwords.enc')") && str_contains($browserLogin, 'Vault data file is unavailable'), 'Verifier migration must fail closed when the encrypted Vault data file is missing or symlinked.');
browserAuthContractAssert(substr_count($authFlow, 'sentryiq_complete_browser_auth_migration(') >= 2, 'Both password/2FA and recovery unlock must migrate existing Vault verifiers.');
browserAuthContractAssert(str_contains($authFlow, 'vault_browser_auth_ensure_verifier($vmk)') && str_contains($authFlow, 'sodium_memzero($vmk)'), 'Verifier migration must derive from the successfully unlocked VMK and clear the transient key.');
browserAuthContractAssert(str_contains($authFlow, 'sentryiq_lock_vault();') && str_contains($authFlow, 'vault_browser_login.php?migration=complete'), 'Verifier migration must destroy the legacy session and return to browser-only unlock.');
browserAuthContractAssert(str_contains($authFlow, "\$_SESSION['copy_code_token']") && str_contains($authFlow, '@unlink($tokenPath)'), 'Successful migration must revoke the legacy 2FA copy token.');

echo "Browser Vault authentication API contract checks passed.\\n";
