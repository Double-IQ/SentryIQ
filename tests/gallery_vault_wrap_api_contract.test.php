<?php

declare(strict_types=1);

$auth = file_get_contents(__DIR__ . '/../app/Auth/GalleryPasskeyAuth.php');
$store = file_get_contents(__DIR__ . '/../cloud/Gallery/Storage/GalleryVaultKeyWrapStore.php');
$secure = file_get_contents(__DIR__ . '/../assets/js/gallery_secure.js');
$crypto = file_get_contents(__DIR__ . '/../assets/js/gallery_crypto.js');
$page = file_get_contents(__DIR__ . '/../app/Gallery/SecurePage.php');
foreach ([$auth, $store, $secure, $crypto, $page] as $source) {
    if (!is_string($source)) throw new RuntimeException('Unable to read Gallery Vault-key wrapper contract source.');
}
function galleryVaultWrapContractAssert(bool $condition, string $message): void
{
    if (!$condition) throw new RuntimeException($message);
}

galleryVaultWrapContractAssert(str_contains($auth, 'sentryiq_require_browser_auth();'), 'Gallery API must accept browser-proof sessions.');
galleryVaultWrapContractAssert(str_contains($auth, 'action') && str_contains($auth, 'vault-wrap') && str_contains($auth, 'save-vault-wrap'), 'Gallery API must expose wrapped-root-key read and write actions.');
galleryVaultWrapContractAssert(str_contains($auth, "if (\$action === 'save-vault-wrap') {\n        sentryiq_require_browser_fresh_auth();"), 'Linking Gallery to the Vault must require fresh browser authentication.');
galleryVaultWrapContractAssert(str_contains($auth, '$galleryVaultWrap->read()') && str_contains($auth, '$galleryVaultWrap->write($envelope)'), 'Gallery wrapper API must use its private validated store.');
galleryVaultWrapContractAssert(str_contains($store, 'LOCK_SH') && str_contains($store, 'LOCK_EX') && str_contains($store, 'fsync'), 'Gallery wrapper store must lock and atomically persist private files.');
galleryVaultWrapContractAssert(str_contains($crypto, 'wrapRootKeyForVault') && str_contains($crypto, 'unwrapRootKeyFromVault'), 'Gallery root key must be authenticated-encrypted under the Vault VMK.');
galleryVaultWrapContractAssert(str_contains($secure, 'unlockWithVaultKey') && str_contains($secure, 'linkToVaultKey'), 'Gallery secure runtime must support automatic Vault unlock and first-time key linking.');
galleryVaultWrapContractAssert(str_contains($secure, 'sentryiq-vault-key-unlock') && str_contains($secure, 'sentryiq-vault-key-lock'), 'Embedded Gallery must receive Vault unlock and lock lifecycle messages.');
galleryVaultWrapContractAssert(str_contains($page, 'vault_key_session.js'), 'Gallery page must load the shared in-memory Vault key lifecycle.');

echo "Gallery Vault-key linking and auto-unlock contract checks passed.\\n";
