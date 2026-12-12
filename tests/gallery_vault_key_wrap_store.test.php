<?php

declare(strict_types=1);

require_once __DIR__ . '/../cloud/Gallery/Storage/GalleryVaultKeyWrapStore.php';

use SentryIQCloud\Gallery\Storage\GalleryVaultKeyWrapStore;

function galleryVaultWrapAssert(bool $condition, string $message): void
{
    if (!$condition) throw new RuntimeException($message);
}

function galleryVaultWrapB64(string $bytes): string
{
    return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
}

$directory = sys_get_temp_dir() . '/sentryiq-gallery-vault-wrap-' . bin2hex(random_bytes(8));
if (!mkdir($directory, 0700)) throw new RuntimeException('Unable to create Gallery Vault-key wrapper test directory.');
chmod($directory, 0700);
$path = $directory . '/gallery_vault_rootkey_wrap.json';

try {
    $store = new GalleryVaultKeyWrapStore($path);
    galleryVaultWrapAssert($store->read() === null, 'A new Gallery Vault-key wrapper store should be empty.');
    $envelope = [
        'version' => 1,
        'algorithm' => 'A256GCM',
        'aad' => 'SentryIQ Gallery root key VMK wrapper v1',
        'iv' => galleryVaultWrapB64(random_bytes(12)),
        'ciphertext' => galleryVaultWrapB64(random_bytes(48)),
    ];
    $store->write($envelope);
    galleryVaultWrapAssert($store->read() === $envelope, 'Valid wrapper must survive atomic store/read.');
    galleryVaultWrapAssert(((fileperms($path) ?: 0) & 0077) === 0, 'Gallery Vault-key wrapper must be owner-only.');

    foreach ([
        array_merge($envelope, ['extra' => 'unknown']),
        array_merge($envelope, ['iv' => galleryVaultWrapB64(random_bytes(11))]),
        array_merge($envelope, ['ciphertext' => galleryVaultWrapB64(random_bytes(47))]),
        array_merge($envelope, ['aad' => 'wrong-context']),
    ] as $invalid) {
        try {
            $store->write($invalid);
            throw new RuntimeException('Malformed Gallery Vault-key wrapper must be rejected.');
        } catch (RuntimeException $error) {
            if ($error->getMessage() === 'Malformed Gallery Vault-key wrapper must be rejected.') throw $error;
        }
    }
    galleryVaultWrapAssert($store->read() === $envelope, 'Rejected wrapper updates must preserve the stored valid envelope.');

    $backup = $path . '.backup';
    rename($path, $backup);
    symlink($backup, $path);
    try {
        $store->read();
        throw new RuntimeException('Gallery Vault-key wrapper symlink must be rejected.');
    } catch (RuntimeException $error) {
        if ($error->getMessage() === 'Gallery Vault-key wrapper symlink must be rejected.') throw $error;
    }
    unlink($path);
    rename($backup, $path);
    unlink($path);
    symlink($directory . '/missing-target', $path);
    try {
        $store->read();
        throw new RuntimeException('Broken Gallery Vault-key wrapper symlink must be rejected.');
    } catch (RuntimeException $error) {
        if ($error->getMessage() === 'Broken Gallery Vault-key wrapper symlink must be rejected.') throw $error;
    }
    unlink($path);

    echo "Gallery Vault-key wrapper store tests passed.\\n";
} finally {
    foreach (glob($directory . '/*') ?: [] as $file) if (is_file($file) || is_link($file)) @unlink($file);
    foreach (glob($directory . '/.*') ?: [] as $file) if (is_file($file) || is_link($file)) @unlink($file);
    @rmdir($directory);
}
