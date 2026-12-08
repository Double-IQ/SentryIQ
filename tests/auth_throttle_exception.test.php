<?php

declare(strict_types=1);

$GLOBALS['vaultUnlockCalls'] = 0;
$GLOBALS['recoveryUnwrapCalls'] = 0;

function vault_unlock(string $password): array|false
{
    $GLOBALS['vaultUnlockCalls']++;
    if ($password === 'throws') throw new RuntimeException('vault_unlock:key_wrap_failed');
    if ($password === 'valid') return ['records' => [], 'key' => str_repeat('k', 32)];
    return false;
}

function vault_unwrap_vmk_with_recovery_key(array $envelope, string $recoveryKey): string|false
{
    $GLOBALS['recoveryUnwrapCalls']++;
    if ($recoveryKey === 'valid-recovery') return str_repeat('v', 32);
    if ($recoveryKey === 'short-recovery') return str_repeat('v', 31);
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

authThrottleCheck(sentryiq_bounded_post_string(['field'=>'abc'], 'field', 3) === 'abc', 'Bounded string POST field should be preserved.');
authThrottleCheck(sentryiq_bounded_post_string(['field'=>['abc']], 'field', 100) === false, 'Array-valued auth POST fields should be rejected without conversion warnings.');
authThrottleCheck(sentryiq_bounded_post_string(['field'=>'abcd'], 'field', 3) === false, 'Oversized auth POST fields should be rejected.');
authThrottleCheck(sentryiq_normalize_2fa_code('123456') === '123456', 'Six-digit numeric verification code should pass.');
authThrottleCheck(sentryiq_normalize_2fa_code(' 123456 ') === '123456', 'Whitespace around six-digit code should be normalized.');
authThrottleCheck(sentryiq_normalize_2fa_code('12a456') === false, 'Nonnumeric verification code should fail.');
authThrottleCheck(sentryiq_normalize_2fa_code('12345') === false, 'Short verification code should fail.');
authThrottleCheck(sentryiq_normalize_2fa_code(str_repeat('1', 17)) === false, 'Oversized verification code should fail before trimming.');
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
authThrottleCheck(
    sentryiq_safe_recovery_unlock([], 'short-recovery') === false,
    'Recovery unwrap results must be exactly 32 bytes before authentication.'
);

$tokenRoot = sys_get_temp_dir() . '/sentryiq-2fa-token-' . bin2hex(random_bytes(8));
if (!mkdir($tokenRoot, 0700, true)) throw new RuntimeException('Unable to create token test directory.');
try {
    $tokenPath = $tokenRoot . '/token.json';
    authThrottleCheck(sentryiq_create_private_token_file($tokenPath, '{"code":"123456"}'), 'Private 2FA token file should be created.');
    authThrottleCheck(file_get_contents($tokenPath) === '{"code":"123456"}', 'Private 2FA token file must contain the exact complete payload.');
    authThrottleCheck(((int)fileperms($tokenPath) & 0077) === 0, 'Private 2FA token file must be owner-only.');
    authThrottleCheck(!sentryiq_create_private_token_file($tokenPath, '{"code":"654321"}'), 'Existing token file must never be overwritten.');
    authThrottleCheck(file_get_contents($tokenPath) === '{"code":"123456"}', 'Rejected duplicate token creation must preserve the original payload.');
    $outsidePath = $tokenRoot . '/outside.json';
    file_put_contents($outsidePath, 'outside');
    $linkPath = $tokenRoot . '/linked.json';
    if (symlink($outsidePath, $linkPath)) {
        authThrottleCheck(!sentryiq_create_private_token_file($linkPath, '{"code":"000000"}'), 'Symlinked token destination must be rejected.');
        authThrottleCheck(file_get_contents($outsidePath) === 'outside', 'Symlink target must remain unchanged.');
    }
} finally {
    foreach (['token.json','outside.json','linked.json'] as $name) {
        $path = $tokenRoot . '/' . $name;
        if (is_link($path) || is_file($path)) unlink($path);
    }
    rmdir($tokenRoot);
}

echo "Authentication input and 2FA token regression tests passed.\\n";
