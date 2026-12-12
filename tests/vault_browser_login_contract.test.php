<?php

declare(strict_types=1);

$login = file_get_contents(__DIR__ . '/../assets/js/vault_browser_login.js');
$ui = file_get_contents(__DIR__ . '/../assets/js/vault_browser_login_ui.js');
$page = file_get_contents(__DIR__ . '/../vault_browser_login.php');
$authApi = file_get_contents(__DIR__ . '/../api/vault-browser-auth.php');
$passkeyAuth = file_get_contents(__DIR__ . '/../app/Auth/PasskeyAuth.php');
$bootstrap = file_get_contents(__DIR__ . '/../app/Security/SecurityBootstrap.php');
$passkeysPage = file_get_contents(__DIR__ . '/../app/Auth/Passkeys.php');
$gallery = file_get_contents(__DIR__ . '/../assets/js/gallery_secure.js');
foreach ([$login, $ui, $page, $authApi, $passkeyAuth, $bootstrap, $passkeysPage, $gallery] as $source) {
    if (!is_string($source)) throw new RuntimeException('Unable to read browser login contract source.');
}
function browserLoginContractAssert(bool $condition, string $message): void
{
    if (!$condition) throw new RuntimeException($message);
}

browserLoginContractAssert(str_contains($login, 'unwrapVaultKey(snapshot.envelope, password'), 'Password VMK unwrap must run in browser crypto.');
browserLoginContractAssert(str_contains($login, 'unwrapRecoveryKey(snapshot.envelope, recoveryKey'), 'Recovery VMK unwrap must run in browser crypto.');
browserLoginContractAssert(str_contains($login, 'unlockWithRegisteredPasskey') && str_contains($login, 'action: \'browser-login\''), 'Passkey assertions must return an encrypted VMK wrapper for client unwrap.');
$browserPasskeyStart = strpos($passkeyAuth, "if (\$action==='browser-login')");
$browserPasskeyEnd = strpos($passkeyAuth, "throw new RuntimeException('Unknown passkey operation.')", $browserPasskeyStart === false ? 0 : $browserPasskeyStart);
$browserPasskeyCode = $browserPasskeyStart !== false && $browserPasskeyEnd !== false
    ? substr($passkeyAuth, $browserPasskeyStart, $browserPasskeyEnd - $browserPasskeyStart)
    : '';
browserLoginContractAssert(str_contains($browserPasskeyCode, 'openssl_verify') && str_contains($browserPasskeyCode, "'wrap'=>(array)(\$record['wrap']??[])"), 'Browser passkey API must verify assertion and return only encrypted VMK wrap.');
browserLoginContractAssert(str_contains($browserPasskeyCode, "\$previous!==0||\$auth['counter']!==0") && str_contains($browserPasskeyCode, 'Passkey signature counter validation failed.'), 'Passkey signature counters must reject rollback to zero after a nonzero counter was observed.');
browserLoginContractAssert(!str_contains($browserPasskeyCode, 'pk_unwrap(') && !str_contains($browserPasskeyCode, 'sentryiq_mark_authenticated('), 'Browser passkey API must not unwrap or store the VMK server-side.');
browserLoginContractAssert(str_contains($passkeyAuth, 'browser-register-options') && str_contains($passkeyAuth, "if (\$action==='browser-register')"), 'Browser passkey enrollment must use the separate proof-authenticated registration flow.');
browserLoginContractAssert(str_contains($passkeysPage, 'sentryiq_require_browser_auth();') && str_contains($passkeysPage, 'passkey-message'), 'Passkey management must remain available under the browser-only session.');
browserLoginContractAssert(str_contains($page, 'href="passkeys.php"') && str_contains($passkeyAuth, 'Fresh browser Vault authentication is required before passkey removal.'), 'The browser Vault must expose fresh-authenticated passkey removal.');
$passkeyDeleteStart = strpos($passkeyAuth, "if (\$action==='delete')");
$passkeyDeleteEnd = strpos($passkeyAuth, "if (\$action==='browser-login')", $passkeyDeleteStart === false ? 0 : $passkeyDeleteStart);
$passkeyDeleteCode = $passkeyDeleteStart !== false && $passkeyDeleteEnd !== false
    ? substr($passkeyAuth, $passkeyDeleteStart, $passkeyDeleteEnd - $passkeyDeleteStart)
    : '';
browserLoginContractAssert(str_contains($passkeyDeleteCode, 'sentryiq_require_browser_auth();') && !str_contains($passkeyDeleteCode, 'sentryiq_require_auth();'), 'Passkey removal must use the browser-proof session, not a PHP-held VMK.');
browserLoginContractAssert(str_contains($passkeyAuth, "\$contentLength>65536") && str_contains($passkeyAuth, "0,65537"), 'Passkey assertion and registration request bodies must be size bounded.');
browserLoginContractAssert(str_contains($passkeyAuth, '$registrationLock=pk_lock_store()') && str_contains($passkeyAuth, 'Concurrent first-time registrations'), 'First-time passkey registrations must share a stable PRF salt under the passkey-store lock.');
browserLoginContractAssert(str_contains($login, 'createChallengeProof(masterKey, snapshot.challenge)'), 'Browser must prove VMK possession without posting the VMK.');
browserLoginContractAssert(str_contains($login, 'action: \'verify-key\''), 'Browser login must submit the key-possession proof.');
browserLoginContractAssert(!str_contains($login, 'email: email'), 'Browser login must not choose the server-side 2FA destination.');
browserLoginContractAssert(!str_contains($login, "system['2fa_email']"), 'Encrypted profile email must not be treated as the browser 2FA destination.');
browserLoginContractAssert(str_contains($login, 'action: \'verify-2fa\''), 'Browser login must complete email second factor.');
browserLoginContractAssert(str_contains($login, 'VaultBrowserController.unlock(keyForController)'), 'Browser login must hand the unlocked key to the in-memory Vault controller.');
browserLoginContractAssert(!str_contains($login, 'master_key:'), 'Browser login must not serialize the VMK into request payloads.');
browserLoginContractAssert(str_contains($ui, 'SentryIQVaultBrowserController.addRecord(record)'), 'Browser UI must use encrypted client CRUD.');
browserLoginContractAssert(str_contains($ui, "BEGIN PUBLIC KEY-----\\n") && !str_contains($ui, "BEGIN PUBLIC KEY-----\\\\n"), 'Browser passkey public key must be encoded as PEM with real line breaks.');
browserLoginContractAssert(str_contains($ui, "replace(/\\+/g, '-')") && str_contains($ui, "replace(/\\//g, '_')"), 'Browser passkey credential fields must use correct base64url alphabet conversion.');
browserLoginContractAssert(str_contains($ui, 'SentryIQVaultBrowserController.updateRecord(id, record)'), 'Browser UI must use encrypted client edit.');
browserLoginContractAssert(str_contains($ui, 'SentryIQVaultBrowserController.deleteRecord'), 'Browser UI must use encrypted client delete.');
browserLoginContractAssert(str_contains($ui, 'browser-vault-record-search') && str_contains($ui, 'browser-vault-record-category-filter') && str_contains($ui, 'browser-vault-record-folder-filter'), 'Browser Vault UI must support search, category and folder filtering.');
browserLoginContractAssert(str_contains($ui, 'browser-vault-settings-form') && str_contains($ui, 'updateRecord(system.id, system)'), 'Vault account settings must save through encrypted client CRUD.');
browserLoginContractAssert(str_contains($ui, 'browser-vault-generate-password'), 'Browser Vault UI must include a local password generator.');
browserLoginContractAssert(str_contains($ui, 'action: \'browser-register\'') && str_contains($ui, 'wrapVaultKey(vmk, prfOutput, salt, credentialId)'), 'Passkey enrollment must wrap the VMK in browser before storage.');
browserLoginContractAssert(str_contains($ui, 'sentryiq-vault-key-lock') && str_contains($ui, 'hidden iframe remains live'), 'Vault lock must propagate to the embedded Gallery even when its iframe is hidden.');
browserLoginContractAssert(str_contains($ui, 'keyBytes.fill(0)') && str_contains($ui, 'key: keyBytes'), 'Temporary Gallery key handoff bytes must be cleared immediately after postMessage.');
browserLoginContractAssert(str_contains($gallery, 'event.data.key.fill(0)') && str_contains($gallery, 'new Uint8Array(event.data.key)'), 'Gallery must clear its cloned parent-message VMK bytes after copying into a zeroable buffer.');
browserLoginContractAssert(str_contains($login, 'wipePlaintext(records)') && str_contains($login, 'new WeakSet()'), 'Browser authentication must recursively clear nested decrypted account records.');
browserLoginContractAssert(str_contains($ui, 'wipePlaintext(allRecords)') && str_contains($ui, 'allRecords = [];'), 'Vault lock must clear all UI-held decrypted record copies.');
browserLoginContractAssert(str_contains($ui, "browser-vault-settings-email').value = ''") && str_contains($ui, "'browser-vault-settings-email'"), 'Vault lock and pagehide must clear decrypted settings fields from the DOM.');
browserLoginContractAssert(str_contains($page, 'libsodium.js-0.8.4-sumo.js') && str_contains($page, 'vault_browser_login_ui.js'), 'Browser login page must load pinned local crypto and UI scripts.');
browserLoginContractAssert(str_contains($bootstrap, "header('Location: vault_browser_login.php')"), 'Locked default Vault entry must route to browser-only unlock.');
browserLoginContractAssert(str_contains($bootstrap, '$showFirstRunRecovery') && str_contains($bootstrap, 'sentryiq_lock_vault();'), 'Canonical Vault cutover must preserve first-run recovery display and clear legacy PHP VMK sessions.');
browserLoginContractAssert(str_contains($bootstrap, "['vault_browser_login.php', 'vault-browser-auth.php']") && str_contains($bootstrap, 'Legacy server-side Vault sessions are retired.'), 'All pre-cutover server-key sessions must be retired except when replaced by a fresh browser-auth session.');
browserLoginContractAssert(!str_contains($page, 'index.php?password=1'), 'Browser unlock must not advertise the legacy server-side login fallback.');
browserLoginContractAssert(str_contains($passkeyAuth, "in_array(\$action,['register','login'],true)") && str_contains($passkeyAuth, 'Server-side passkey VMK handling is disabled.'), 'Legacy passkey enrollment and login must not unwrap or retain the VMK server-side.');
browserLoginContractAssert(!str_contains($passkeyAuth, 'function pk_wrap(') && !str_contains($passkeyAuth, 'function pk_unwrap('), 'The passkey endpoint must not retain server-side VMK wrapping or unwrapping helpers.');
browserLoginContractAssert(str_contains($passkeyAuth, "hash_equals(\$expectedCsrf,\$providedCsrf)") && str_contains($passkeyAuth, "\$request['csrf_token']"), 'Browser passkey assertion must be bound to the session CSRF token.');
browserLoginContractAssert(str_contains($authApi, '$_SESSION[\'browser_authenticated\'] = true'), 'Browser login API must establish the browser-only session.');
browserLoginContractAssert(str_contains($authApi, 'unset($_SESSION[\'master_key\']'), 'Browser login API must clear the server VMK session value.');

echo "Browser Vault login and client CRUD contract checks passed.\\n";
