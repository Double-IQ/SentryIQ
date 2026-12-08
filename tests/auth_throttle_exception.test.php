<?php

declare(strict_types=1);

$GLOBALS['vaultUnlockCalls'] = 0;
$GLOBALS['recoveryUnwrapCalls'] = 0;
function vault_unwrap_vmk_with_recovery_key(array $envelope, string $recoveryKey): string|false
{
    $GLOBALS['recoveryUnwrapCalls']++;
    return $recoveryKey === 'valid-recovery' ? str_repeat('v', 32) : false;
}
function vault_unlock(string $password): array|false
{
    $GLOBALS['vaultUnlockCalls']++;
    if ($password === 'throws') throw new RuntimeException('vault_unlock:key_wrap_failed');
    if ($password === 'valid') return ['records' => [], 'key' => str_repeat('k', 32)];
    return false;
}

$_SERVER['REQUEST_METHOD'] = 'GET';
require_once __DIR__ . '/../app/Auth/AuthFlow.php';

function authThrottleCheck(bool $condition, string $message): void
{
    if (!$condition) throw new RuntimeException($message);
}

authThrottleCheck(
    sentryiq_safe_vault_unlock('throws') === false,
    'An exception from vault_unlock must be normalized to a failed authentication result.'
);
authThrottleCheck(
    sentryiq_safe_vault_unlock('wrong') === false,
    'A false vault_unlock result must remain a failed authentication result.'
);
authThrottleCheck(
    sentryiq_safe_vault_unlock('') === false,
    'An empty password must fail without invoking vault_unlock.'
);
$callsBeforeOversized = $GLOBALS['vaultUnlockCalls'];
authThrottleCheck(
    sentryiq_safe_vault_unlock(str_repeat('x', 4097)) === false,
    'Passwords exceeding the 4096-byte input bound must be rejected.'
);
authThrottleCheck(
    $GLOBALS['vaultUnlockCalls'] === $callsBeforeOversized,
    'Oversized passwords must be rejected before vault_unlock and KDF processing.'
);
$valid = sentryiq_safe_vault_unlock('valid');
authThrottleCheck(
    is_array($valid) && isset($valid['key']),
    'A valid vault unlock result must be preserved.'
);
$recoveryCallsBeforeOversized = $GLOBALS['recoveryUnwrapCalls'];
authThrottleCheck(
    sentryiq_safe_recovery_unlock([], str_repeat('A', 257)) === false,
    'Recovery keys exceeding the input bound must be rejected.'
);
authThrottleCheck(
    $GLOBALS['recoveryUnwrapCalls'] === $recoveryCallsBeforeOversized,
    'Oversized recovery keys must be rejected before recovery KDF processing.'
);
authThrottleCheck(
    sentryiq_safe_recovery_unlock([], 'valid-recovery') === str_repeat('v', 32),
    'A valid recovery unwrap result must be preserved.'
);

echo "Authentication throttle exception regression tests passed.\\n";
