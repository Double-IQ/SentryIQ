<?php

declare(strict_types=1);

require_once __DIR__ . '/../app/Security/SecurityBootstrap.php';

function sessionExpiryCheck(bool $condition, string $message): void
{
    if (!$condition) throw new RuntimeException($message);
}

$defaultCsp = sentryiq_build_content_security_policy(false);
$browserArgonCsp = sentryiq_build_content_security_policy(false, '', false, true);
sessionExpiryCheck(!str_contains($defaultCsp, 'wasm-unsafe-eval'), 'WASM execution permission must remain disabled on ordinary pages.');
sessionExpiryCheck(str_contains($browserArgonCsp, 'wasm-unsafe-eval') && !str_contains($browserArgonCsp, 'unsafe-inline'), 'Browser Argon2 login may allow local WASM without enabling inline scripts.');

$now = 100000;
$key = str_repeat('k', 32);
$active = [
    'master_key' => $key,
    'authenticated_at' => $now - 3600,
    'last_activity' => $now - 30,
];
sessionExpiryCheck(
    !sentryiq_authenticated_session_expired($active, $now),
    'An active session inside both limits should remain valid.'
);

$browserActive = [
    'browser_authenticated' => true,
    'auth_mode' => 'browser-vmk-proof',
    'authenticated_at' => $now - 3600,
    'last_activity' => $now - 30,
];
sessionExpiryCheck(
    !sentryiq_authenticated_session_expired($browserActive, $now),
    'Proof-authenticated browser sessions inside both limits should remain valid.'
);
$browserIdleExpired = $browserActive;
$browserIdleExpired['last_activity'] = $now - SENTRYIQ_IDLE_TIMEOUT - 1;
sessionExpiryCheck(
    sentryiq_authenticated_session_expired($browserIdleExpired, $now),
    'Proof-authenticated browser sessions must obey the idle timeout.'
);
$browserAbsoluteExpired = $browserActive;
$browserAbsoluteExpired['authenticated_at'] = $now - SENTRYIQ_ABSOLUTE_SESSION_TIMEOUT - 1;
$browserAbsoluteExpired['last_activity'] = $now - 1;
sessionExpiryCheck(
    sentryiq_authenticated_session_expired($browserAbsoluteExpired, $now),
    'Proof-authenticated browser sessions must obey the absolute timeout.'
);
$invalidBrowserMode = $browserActive;
$invalidBrowserMode['auth_mode'] = 'untrusted';
sessionExpiryCheck(
    !sentryiq_authenticated_session_expired($invalidBrowserMode, $now),
    'An unrecognized browser auth mode must not be treated as an authenticated session.'
);

$idleExpired = $active;
$idleExpired['last_activity'] = $now - SENTRYIQ_IDLE_TIMEOUT - 1;
sessionExpiryCheck(
    sentryiq_authenticated_session_expired($idleExpired, $now),
    'Idle sessions must expire after the configured inactivity window.'
);

$absoluteExpired = $active;
$absoluteExpired['authenticated_at'] = $now - SENTRYIQ_ABSOLUTE_SESSION_TIMEOUT - 1;
$absoluteExpired['last_activity'] = $now - 1;
sessionExpiryCheck(
    sentryiq_authenticated_session_expired($absoluteExpired, $now),
    'Active sessions must expire at the absolute lifetime even with recent activity.'
);

$missingStart = $active;
unset($missingStart['authenticated_at']);
sessionExpiryCheck(
    sentryiq_authenticated_session_expired($missingStart, $now),
    'Authenticated sessions without a start timestamp must fail closed.'
);

$futureStart = $active;
$futureStart['authenticated_at'] = $now + 6;
sessionExpiryCheck(
    sentryiq_authenticated_session_expired($futureStart, $now),
    'Authenticated sessions with a future start timestamp must fail closed.'
);

// The companion's CSRF-protected vault-lock operation is also a full
// server-side sign-out: it clears session data and destroys the PHP session.
if (session_status() === PHP_SESSION_ACTIVE) session_write_close();
$lockSessionId = bin2hex(random_bytes(16));
session_id($lockSessionId);
sessionExpiryCheck(session_start(), 'A fresh test session should start.');
$_SESSION = [
    'app_username' => 'owner-test',
    'master_key' => str_repeat('m', 32),
    'csrf_token' => str_repeat('c', 64),
];
sentryiq_lock_vault();
sessionExpiryCheck(
    session_status() === PHP_SESSION_NONE,
    'Lock/sign-out must destroy the active PHP session.'
);
sessionExpiryCheck(
    $_SESSION === [],
    'Lock/sign-out must clear all in-memory session data.'
);
session_id($lockSessionId);
sessionExpiryCheck(session_start(), 'The destroyed session ID should be reopenable as a new session.');
sessionExpiryCheck(
    !isset($_SESSION['master_key'], $_SESSION['app_username'], $_SESSION['csrf_token']),
    'A destroyed session must not restore authentication or CSRF state.'
);
$_SESSION = [];
session_destroy();

echo "Authenticated session expiry tests passed.\n";
