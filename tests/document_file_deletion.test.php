<?php

declare(strict_types=1);

require_once __DIR__ . '/../cloud/Documents/DocumentFileDeletion.php';

use SentryIQCloud\Documents\DocumentFileDeletion;

function documentFileDeletionCheck(bool $condition, string $message): void
{
    if (!$condition) throw new RuntimeException($message);
}

$root = sys_get_temp_dir() . '/sentryiq-document-delete-' . bin2hex(random_bytes(8));
if (!mkdir($root, 0700, true)) throw new RuntimeException('Unable to prepare deletion test workspace.');
try {
    $file = $root . '/blob.enc';
    file_put_contents($file, 'ciphertext');
    documentFileDeletionCheck(DocumentFileDeletion::delete($file), 'Existing regular blob should delete successfully.');
    documentFileDeletionCheck(!file_exists($file), 'Successful deletion should remove the blob.');
    documentFileDeletionCheck(DocumentFileDeletion::delete($file), 'Already-missing blob should be idempotent.');

    $target = $root . '/target.enc';
    $link = $root . '/linked.enc';
    file_put_contents($target, 'ciphertext');
    if (!symlink($target, $link)) throw new RuntimeException('Unable to create symlink fixture.');
    documentFileDeletionCheck(!DocumentFileDeletion::delete($link), 'Symlinked blob path must fail closed.');
    documentFileDeletionCheck(file_exists($target), 'Rejected symlink deletion must preserve target.');
} finally {
    if (is_link($root . '/linked.enc')) unlink($root . '/linked.enc');
    if (is_file($root . '/target.enc')) unlink($root . '/target.enc');
    if (is_file($root . '/blob.enc')) unlink($root . '/blob.enc');
    rmdir($root);
}

echo "Fail-closed document deletion tests passed.\\n";
