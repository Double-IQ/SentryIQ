<?php

declare(strict_types=1);

require_once dirname(__DIR__) . '/app/Security/SecurityBootstrap.php';
require_once dirname(__DIR__) . '/app/Auth/ThrottleStore.php';
require_once dirname(__DIR__) . '/app/Vault/CiphertextEnvelopeStore.php';

use SentryIQ\Auth\ThrottleStore;
use SentryIQ\Vault\CiphertextEnvelopeStore;

sentryiq_security_bootstrap();
header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
header('Pragma: no-cache');
header('Vary: Cookie');

function browser_auth_json(int $status, array $payload): never
{
    http_response_code($status);
    echo json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
    exit;
}

function browser_auth_b64url(string $bytes): string
{
    return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
}

function browser_auth_unb64url(mixed $value, int $length): string|false
{
    if (!is_string($value) || !preg_match('/^[A-Za-z0-9_-]+$/', $value)) return false;
    $decoded = base64_decode(strtr($value, '-_', '+/') . str_repeat('=', (4 - strlen($value) % 4) % 4), true);
    if (!is_string($decoded) || strlen($decoded) !== $length || !hash_equals(browser_auth_b64url($decoded), $value)) return false;
    return $decoded;
}

function browser_auth_csrf(array $request): void
{
    $provided = trim((string)($_SERVER['HTTP_X_CSRF_TOKEN'] ?? $request['csrf_token'] ?? ''));
    $expected = (string)($_SESSION['csrf_token'] ?? '');
    if ($provided === '' || $expected === '' || !hash_equals($expected, $provided)) {
        browser_auth_json(403, ['error' => 'csrf_validation_failed']);
    }
}

function browser_auth_store(): ThrottleStore
{
    $dataDirectory = sentryiq_data_dir();
    if ($dataDirectory === '') browser_auth_json(503, ['error' => 'browser_auth_unavailable']);
    return new ThrottleStore($dataDirectory . '/auth_throttle.json');
}

function browser_auth_runtime(): string
{
    $dataDirectory = sentryiq_data_dir();
    $engine = $dataDirectory !== '' ? $dataDirectory . '/vault_engine.php' : '';
    if ($engine === '' || is_link($engine) || !is_file($engine)) browser_auth_json(503, ['error' => 'browser_auth_unavailable']);
    require_once $engine;
    if (!function_exists('vault_browser_auth_verify_proof')) browser_auth_json(503, ['error' => 'browser_auth_unavailable']);
    return $dataDirectory;
}

function browser_auth_visitor_ip(): string
{
    $ip = trim((string)($_SERVER['REMOTE_ADDR'] ?? ''));
    return filter_var($ip, FILTER_VALIDATE_IP) ? $ip : '0.0.0.0';
}

$action = (string)($_GET['action'] ?? '');
if ($_SERVER['REQUEST_METHOD'] === 'GET' && $action === 'challenge') {
    $dataDirectory = browser_auth_runtime();
    $throttle = browser_auth_store();
    $ip = browser_auth_visitor_ip();
    if ($throttle->blocked('browser_vmk_auth', $ip, 5, 900)) {
        browser_auth_json(429, ['error' => 'authentication_rate_limited']);
    }
    if (!$throttle->claimCooldown('browser_vmk_challenge', $ip, 10)) {
        browser_auth_json(429, ['error' => 'challenge_cooldown']);
    }
    $verifierPath = $dataDirectory . '/vault_browser_auth_verifier.bin';
    if (is_link($verifierPath) || !is_file($verifierPath)) {
        browser_auth_json(503, ['error' => 'browser_auth_not_provisioned']);
    }
    try {
        $snapshot = (new CiphertextEnvelopeStore($dataDirectory))->read();
    } catch (Throwable) {
        browser_auth_json(503, ['error' => 'vault_envelope_unavailable']);
    }
    $challenge = random_bytes(32);
    $_SESSION['browser_vmk_challenge'] = browser_auth_b64url($challenge);
    $_SESSION['browser_vmk_challenge_started_at'] = time();
    $_SESSION['browser_vmk_2fa_attempts'] = 0;
    browser_auth_json(200, [
        'protocol' => 'SENTRYIQ-BROWSER-AUTH-V1',
        'challenge' => browser_auth_b64url($challenge),
        'envelope' => $snapshot['envelope'],
        'csrf_token' => sentryiq_csrf_token(),
    ]);
}

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    header('Allow: GET, POST');
    browser_auth_json(405, ['error' => 'method_not_allowed']);
}

$contentLength = (int)($_SERVER['CONTENT_LENGTH'] ?? 0);
if ($contentLength <= 0 || $contentLength > 8192) browser_auth_json(413, ['error' => 'request_too_large']);
$raw = file_get_contents('php://input', false, null, 0, 8193);
if (!is_string($raw) || strlen($raw) > 8192) browser_auth_json(413, ['error' => 'request_too_large']);
try { $request = is_string($raw) ? json_decode($raw, true, 16, JSON_THROW_ON_ERROR) : null; }
catch (Throwable) { browser_auth_json(400, ['error' => 'invalid_json']); }
if (!is_array($request)) browser_auth_json(400, ['error' => 'invalid_request']);
browser_auth_csrf($request);
$dataDirectory = browser_auth_runtime();
$throttle = browser_auth_store();
$ip = browser_auth_visitor_ip();
$action = (string)($request['action'] ?? '');
$requestKeys = array_keys($request); sort($requestKeys);
$allowedKeys = match ($action) {
    'verify-key' => ['action', 'csrf_token', 'proof'],
    'verify-2fa' => ['action', 'code', 'csrf_token'],
    'lock' => ['action', 'csrf_token'],
    default => [],
};
sort($allowedKeys);
if ($allowedKeys === [] || $requestKeys !== $allowedKeys) browser_auth_json(400, ['error' => 'invalid_request_fields']);

if ($action === 'verify-key') {
    if ($throttle->blocked('browser_vmk_auth', $ip, 5, 900)) browser_auth_json(429, ['error' => 'authentication_rate_limited']);
    $started = (int)($_SESSION['browser_vmk_challenge_started_at'] ?? 0);
    $challengeEncoded = (string)($_SESSION['browser_vmk_challenge'] ?? '');
    unset($_SESSION['browser_vmk_challenge'], $_SESSION['browser_vmk_challenge_started_at']);
    if ($started <= 0 || time() - $started > 300) browser_auth_json(400, ['error' => 'challenge_expired']);
    $challenge = browser_auth_unb64url($challengeEncoded, 32);
    $proof = browser_auth_unb64url($request['proof'] ?? null, 32);
    // First-run setup stores the owner 2FA destination in the private runtime config.
    // Read that provisioned value directly; the public pointer config intentionally omits it.
    $email = '';
    $privateConfigFile = $dataDirectory . '/sentryiq_config.php';
    if (is_file($privateConfigFile) && !is_link($privateConfigFile)) {
        try {
            $privateConfig = require $privateConfigFile;
            if (is_array($privateConfig)) $email = trim((string)($privateConfig['two_fa_email'] ?? ''));
        } catch (Throwable) {
            $email = '';
        }
    }
    // Retain compatibility with deployments that provision the legacy constant.
    if ($email === '' && defined('TWO_FA_EMAIL')) $email = trim((string)TWO_FA_EMAIL);
    if ($challenge === false || $proof === false) {
        $throttle->failure('browser_vmk_auth', $ip, 5, 900, 900);
        browser_auth_json(400, ['error' => 'browser_auth_proof_rejected']);
    }
    if (!vault_browser_auth_verify_proof($challenge, $proof)) {
        $throttle->failure('browser_vmk_auth', $ip, 5, 900, 900);
        log_security_event('FAILED_BROWSER_VMK_PROOF', $ip, 'unknown');
        browser_auth_json(401, ['error' => 'browser_auth_proof_rejected']);
    }
    // The destination is deployment-controlled, never selected by the browser.
    if (!filter_var($email, FILTER_VALIDATE_EMAIL) || strlen($email) > 254) {
        log_security_event('BROWSER_2FA_DESTINATION_NOT_CONFIGURED', $ip, 'browser-vmk-user');
        browser_auth_json(503, ['error' => 'browser_auth_2fa_destination_not_configured']);
    }
    if (!$throttle->claimCooldown('browser_2fa_email', $ip, 60)) {
        browser_auth_json(429, ['error' => 'verification_email_cooldown']);
    }
    $code = str_pad((string)random_int(0, 999999), 6, '0', STR_PAD_LEFT);
    $configFile = dirname(__DIR__) . '/sentryiq_config.php';
    $config = is_file($configFile) && !is_link($configFile) ? require $configFile : [];
    $baseUrl = is_array($config) ? trim((string)($config['base_url'] ?? '')) : '';
    $parts = filter_var($baseUrl, FILTER_VALIDATE_URL) ? parse_url($baseUrl) : false;
    if (!is_array($parts) || strtolower((string)($parts['scheme'] ?? '')) !== 'https' || empty($parts['host'])) {
        browser_auth_json(503, ['error' => 'authentication_configuration_invalid']);
    }
    $sender = 'security@' . (string)$parts['host'];
    $headers = "MIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\nFrom: SentryIQ Security <" . $sender . ">\r\nReply-To: " . $sender . "\r\n";
    $message = "Your SentryIQ browser-unlock verification code is: " . $code . "\n\nIt expires in five minutes. If you did not request access, ignore this message.";
    if (!mail($email, 'SentryIQ Vault Access: Browser 2FA', $message, $headers)) {
        log_security_event('BROWSER_2FA_EMAIL_FAILED', $ip, 'browser-vmk-user');
        browser_auth_json(503, ['error' => 'verification_email_unavailable']);
    }
    $_SESSION['browser_vmk_pending_code'] = $code;
    $_SESSION['browser_vmk_pending_email'] = $email;
    $_SESSION['browser_vmk_pending_username'] = 'browser-vmk-user';
    $_SESSION['browser_vmk_pending_started_at'] = time();
    $_SESSION['browser_vmk_2fa_attempts'] = 0;
    $throttle->clear('browser_vmk_auth', $ip);
    log_security_event('BROWSER_VMK_PROOF_ACCEPTED_2FA_SENT', $ip, 'browser-vmk-user');
    browser_auth_json(200, ['protocol' => 'SENTRYIQ-BROWSER-AUTH-V1', 'status' => 'pending_2fa']);
}

if ($action === 'verify-2fa') {
    $started = (int)($_SESSION['browser_vmk_pending_started_at'] ?? 0);
    $expected = (string)($_SESSION['browser_vmk_pending_code'] ?? '');
    $username = (string)($_SESSION['browser_vmk_pending_username'] ?? 'unknown');
    if ($started <= 0 || time() - $started > 300 || $expected === '') {
        unset($_SESSION['browser_vmk_pending_code'], $_SESSION['browser_vmk_pending_email'], $_SESSION['browser_vmk_pending_username'], $_SESSION['browser_vmk_pending_started_at']);
        browser_auth_json(400, ['error' => 'verification_expired']);
    }
    $code = (string)($request['code'] ?? '');
    if (!preg_match('/^[0-9]{6}$/D', $code) || !hash_equals($expected, $code)) {
        $attempts = (int)($_SESSION['browser_vmk_2fa_attempts'] ?? 0) + 1;
        $_SESSION['browser_vmk_2fa_attempts'] = $attempts;
        $throttle->failure('browser_vmk_2fa', $ip, 5, 900, 900);
        log_security_event('FAILED_BROWSER_VMK_2FA', $ip, $username);
        if ($attempts >= 5 || $throttle->blocked('browser_vmk_2fa', $ip, 5, 900)) {
            unset($_SESSION['browser_vmk_pending_code'], $_SESSION['browser_vmk_pending_email'], $_SESSION['browser_vmk_pending_username'], $_SESSION['browser_vmk_pending_started_at']);
            browser_auth_json(429, ['error' => 'verification_rate_limited']);
        }
        browser_auth_json(401, ['error' => 'invalid_verification_code']);
    }
    session_regenerate_id(true);
    $_SESSION['browser_authenticated'] = true;
    $_SESSION['auth_mode'] = 'browser-vmk-proof';
    $_SESSION['app_username'] = $username;
    $_SESSION['authenticated_at'] = time();
    $_SESSION['last_activity'] = time();
    unset($_SESSION['master_key'], $_SESSION['pending_key'], $_SESSION['pending_username'], $_SESSION['two_fa_code'],
        $_SESSION['copy_code_token'], $_SESSION['pending_started_at'], $_SESSION['two_fa_attempts'],
        $_SESSION['browser_vmk_pending_code'], $_SESSION['browser_vmk_pending_email'],
        $_SESSION['browser_vmk_pending_username'], $_SESSION['browser_vmk_pending_started_at'],
        $_SESSION['browser_vmk_2fa_attempts']);
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    $throttle->clear('browser_vmk_2fa', $ip);
    log_security_event('SUCCESSFUL_BROWSER_VMK_LOGIN', $ip, $username);
    browser_auth_json(200, ['protocol' => 'SENTRYIQ-BROWSER-AUTH-V1', 'status' => 'authenticated', 'csrf_token' => $_SESSION['csrf_token']]);
}

if ($action === 'lock') {
    $browserAuthenticated = ($_SESSION['browser_authenticated'] ?? false) === true;
    if (!$browserAuthenticated) browser_auth_json(403, ['error' => 'authentication_required']);
    sentryiq_lock_vault();
    unset($_SESSION['browser_authenticated'], $_SESSION['auth_mode'], $_SESSION['app_username'],
        $_SESSION['authenticated_at'], $_SESSION['last_activity'], $_SESSION['browser_vmk_challenge'],
        $_SESSION['browser_vmk_challenge_started_at'], $_SESSION['browser_vmk_pending_code'],
        $_SESSION['browser_vmk_pending_email'], $_SESSION['browser_vmk_pending_username'],
        $_SESSION['browser_vmk_pending_started_at'], $_SESSION['browser_vmk_2fa_attempts']);
    session_regenerate_id(true);
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    browser_auth_json(200, ['protocol' => 'SENTRYIQ-BROWSER-AUTH-V1', 'status' => 'locked', 'csrf_token' => $_SESSION['csrf_token']]);
}

browser_auth_json(400, ['error' => 'unknown_action']);
