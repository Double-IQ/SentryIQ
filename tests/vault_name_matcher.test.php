<?php

declare(strict_types=1);

require_once __DIR__ . '/../app/Vault/NameMatcher.php';

use SentryIQ\Vault\NameMatcher;

function vaultNameMatcherAssert(bool $condition, string $message): void
{
    if (!$condition) throw new RuntimeException($message);
}

vaultNameMatcherAssert(NameMatcher::equals('Personal', 'personal'), 'ASCII category casing should be ignored.');
vaultNameMatcherAssert(NameMatcher::equals('  Work Folder  ', 'work folder'), 'Folder names should be trimmed and matched case-insensitively.');
if (class_exists(\Normalizer::class)) {
    vaultNameMatcherAssert(NameMatcher::equals("Cafe\u{0301}", "Café"), 'Unicode canonical forms should compare equally when intl is available.');
}
echo "Vault name matcher tests passed.\n";
