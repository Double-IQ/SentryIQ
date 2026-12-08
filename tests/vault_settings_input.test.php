<?php

declare(strict_types=1);

require_once __DIR__ . '/../app/Vault/SettingsInput.php';

use SentryIQ\Vault\SettingsInput;

function vaultSettingsInputCheck(bool $condition, string $message): void
{
    if (!$condition) throw new RuntimeException($message);
}

vaultSettingsInputCheck(SettingsInput::boundedString(['field'=>'abc'], 'field', 3) === 'abc', 'Valid settings input should pass.');
vaultSettingsInputCheck(SettingsInput::boundedString(['field'=>['abc']], 'field', 100) === false, 'Array settings input must be rejected.');
vaultSettingsInputCheck(SettingsInput::boundedString(['field'=>'abcd'], 'field', 3) === false, 'Oversized settings input must be rejected.');
vaultSettingsInputCheck(SettingsInput::boundedString([], 'field', 3) === false, 'Missing settings input must be rejected.');
vaultSettingsInputCheck(SettingsInput::boundedString(['field'=>'x'], 'field', 0) === false, 'Invalid settings field bound must be rejected.');

echo "Vault settings input tests passed.\n";
