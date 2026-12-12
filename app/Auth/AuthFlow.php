<?php

declare(strict_types=1);

require_once __DIR__ . '/ThrottleStore.php';

function sentryiq_get_base_url(): string
{
    $configFile = dirname(__DIR__, 2) . '/sentryiq_config.php';
    $config = is_file($configFile) ? require $configFile : [];
    $baseUrl = is_array($config) ? trim((string)($config['base_url'] ?? '')) : '';
    if (!filter_var($baseUrl, FILTER_VALIDATE_URL)) return '';
    $parts = parse_url($baseUrl);
    if (!is_array($parts) || strtolower((string)($parts['scheme'] ?? '')) !== 'https' || empty($parts['host'])) return '';
    return rtrim($baseUrl, '/');
}

function sentryiq_throttle_store(): \SentryIQ\Auth\ThrottleStore
{
    $dataDirectory = sentryiq_data_dir();
    if ($dataDirectory === '') {
        throw new RuntimeException('Authentication throttle storage is unavailable.');
    }
    return new \SentryIQ\Auth\ThrottleStore($dataDirectory . '/auth_throttle.json');
}

function sentryiq_throttle_blocked(string $scope, string $ip, int $limit, int $window): bool
{
    return sentryiq_throttle_store()->blocked($scope, $ip, $limit, $window);
}

function sentryiq_throttle_failure(string $scope, string $ip, int $limit, int $window, int $lockout): void
{
    sentryiq_throttle_store()->failure($scope, $ip, $limit, $window, $lockout);
}

function sentryiq_throttle_clear(string $scope, string $ip): void
{
    sentryiq_throttle_store()->clear($scope, $ip);
}

function sentryiq_claim_2fa_email_cooldown(string $ip, ?int $now = null): bool
{
    return sentryiq_throttle_store()->claimCooldown('2fa_email', $ip, 60, $now);
}

function sentryiq_bounded_post_string(array $post, string $key, int $maxBytes): string|false
{
    $value = $post[$key] ?? null;
    if (!is_string($value) || $maxBytes < 1 || strlen($value) > $maxBytes) return false;
    return $value;
}

function sentryiq_normalize_2fa_code(string $input): string|false
{
    if (strlen($input) > 16) return false;
    $code = trim($input);
    return preg_match('/^[0-9]{6}$/', $code) === 1 ? $code : false;
}

function sentryiq_create_private_token_file(string $path, string $contents): bool
{
    if ($path === '' || !str_starts_with($path, '/') || $contents === '' || is_link($path) || file_exists($path)) return false;
    $handle = @fopen($path, 'xb');
    if ($handle === false) return false;
    $ok = false;
    try {
        if (!@chmod($path, 0600)) throw new RuntimeException('Token file permissions could not be secured.');
        $length = strlen($contents);
        $written = 0;
        while ($written < $length) {
            $count = fwrite($handle, substr($contents, $written));
            if (!is_int($count) || $count <= 0) throw new RuntimeException('Token file write was incomplete.');
            $written += $count;
        }
        if (!fflush($handle)) throw new RuntimeException('Token file flush failed.');
        if (function_exists('fsync') && !@fsync($handle)) throw new RuntimeException('Token file sync failed.');
        $opened = fstat($handle);
        $linked = @lstat($path);
        if (!is_array($opened) || !is_array($linked)
            || (($opened['mode'] & 0170000) !== 0100000)
            || (($linked['mode'] & 0170000) !== 0100000)
            || $opened['dev'] !== $linked['dev'] || $opened['ino'] !== $linked['ino']
            || $opened['size'] !== $length || (($opened['mode'] & 0077) !== 0)
            || (($linked['mode'] & 0077) !== 0)) {
            throw new RuntimeException('Token file failed integrity or permission checks.');
        }
        $ok = true;
    } catch (Throwable) {
        $ok = false;
    } finally {
        fclose($handle);
        if (!$ok) @unlink($path);
    }
    return $ok;
}

function sentryiq_safe_recovery_unlock(array $envelope, string $recoveryKey): string|false
{
    if ($recoveryKey === '' || strlen($recoveryKey) > 256) return false;
    try {
        $vmk = vault_unwrap_vmk_with_recovery_key($envelope, $recoveryKey);
    } catch (Throwable) {
        return false;
    }
    return is_string($vmk) && strlen($vmk) === 32 ? $vmk : false;
}

function sentryiq_safe_vault_unlock(string $password): array|false
{
    if ($password === '' || strlen($password) > 4096) return false;
    try {
        $unlocked = vault_unlock($password);
    } catch (Throwable) {
        return false;
    }
    return is_array($unlocked) ? $unlocked : false;
}

function sentryiq_complete_browser_auth_migration(string &$vmk, string $username): never
{
    // This is the one-time compatibility bridge for Vaults created before the
    // browser-auth verifier existed. The owner has already unlocked the real
    // VMK and completed the existing email second factor. Persist only its
    // domain-separated verifier, then destroy the legacy PHP session.
    if (strlen($vmk) !== 32 || !vault_browser_auth_ensure_verifier($vmk)) {
        if (function_exists('sodium_memzero')) sodium_memzero($vmk);
        sentryiq_lock_vault();
        http_response_code(503);
        exit('Browser authentication migration could not be completed. Contact the administrator.');
    }
    if (function_exists('sodium_memzero')) sodium_memzero($vmk);
    else $vmk = str_repeat("\0", 32);
    $copyToken = (string)($_SESSION['copy_code_token'] ?? '');
    $dataDirectory = sentryiq_data_dir();
    if ($dataDirectory !== '' && preg_match('/^[a-f0-9]{64}$/D', $copyToken) === 1) {
        $tokenPath = $dataDirectory . '/token_' . $copyToken . '.json';
        if (!is_link($tokenPath)) @unlink($tokenPath);
    }
    log_security_event('BROWSER_AUTH_VERIFIER_MIGRATED', get_visitor_ip(), $username);
    sentryiq_lock_vault();
    header('Location: vault_browser_login.php?migration=complete', true, 302);
    exit;
}

function sentryiq_get_system_config(array $records): array
{
    foreach ($records as $entry) {
        if (($entry['type'] ?? '') === 'system_config') return $entry;
    }
    return [];
}

$decryption_failed = false;
$error_step_2 = '';
$recovery_failed = false;

if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['recovery_login'])) {
    sentryiq_require_csrf();
    $ip = get_visitor_ip();
    if (sentryiq_throttle_blocked('recovery', $ip, 5, 900)) {
        $recovery_failed = true;
    } else {
        $recoveryKey = sentryiq_bounded_post_string($_POST, 'recovery_key', 256);
        try {
            $parts = vault_read_envelope();
            $vmk = $recoveryKey === false ? false : sentryiq_safe_recovery_unlock($parts['envelope'], $recoveryKey);
        } catch (Throwable) {
            $vmk = false;
        }
        if ($vmk === false) {
            sentryiq_throttle_failure('recovery', $ip, 5, 900, 900);
            log_security_event('FAILED_VAULT_RECOVERY', $ip, 'unknown', ['stage'=>'recovery_key']);
            $recovery_failed = true;
        } else {
            $records = load_passwords($vmk);
            if ($records === false) {
                sentryiq_throttle_failure('recovery', $ip, 5, 900, 900);
                log_security_event('FAILED_VAULT_RECOVERY', $ip, 'unknown', ['stage'=>'recovery_decrypt']);
                $recovery_failed = true;
            } else {
                $system = sentryiq_get_system_config($records);
                $username = trim((string)($system['app_username'] ?? 'unknown')) ?: 'unknown';
                sentryiq_throttle_clear('recovery', $ip);
                if (($_SESSION['browser_auth_migration'] ?? false) === true) {
                    sentryiq_complete_browser_auth_migration($vmk, $username);
                }
                sentryiq_mark_authenticated($vmk, $username);
                log_security_event('SUCCESSFUL_VAULT_RECOVERY', $ip, $username, ['stage'=>'recovery_key']);
                header('Location: welcome.php');
                exit;
            }
        }
    }
}

if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['login_step_1'])) {
    sentryiq_require_csrf();

    if (sentryiq_pending_auth_expired()) sentryiq_clear_pending_auth();

    $ip = get_visitor_ip();
    if (sentryiq_throttle_blocked('master', $ip, 5, 900)) {
        $decryption_failed = true;
    } else {
        $password = sentryiq_bounded_post_string($_POST, 'master_password', 4096);
        // vault_unlock() throws for an invalid password envelope; normalize that
        // failure so every wrong-password attempt reaches the throttle counter.
        $unlocked = sentryiq_safe_vault_unlock($password === false ? '' : $password);
        if ($unlocked === false) {
            sentryiq_throttle_failure('master', $ip, 5, 900, 900);
            log_security_event('FAILED_MASTER_PASSWORD', $ip, 'unknown', ['stage'=>'master_password']);
            $decryption_failed = true;
        } else {
            sentryiq_throttle_clear('master', $ip);
            $records = $unlocked['records'];
            $system = sentryiq_get_system_config($records);
            $username = trim((string)($system['app_username'] ?? 'unknown')) ?: 'unknown';
            $email = filter_var(trim((string)($system['2fa_email'] ?? TWO_FA_EMAIL)), FILTER_VALIDATE_EMAIL);
            $baseUrl = sentryiq_get_base_url();

            if (!$email || $baseUrl === '') {
                $decryption_failed = true;
                log_security_event('AUTH_CONFIGURATION_INVALID', $ip, $username);
            } elseif (!sentryiq_claim_2fa_email_cooldown($ip)) {
                log_security_event('2FA_EMAIL_COOLDOWN', $ip, $username, ['stage'=>'master_password']);
                $decryption_failed = true;
            } else {
                $twoFaCode = str_pad((string)random_int(100000, 999999), 6, '0', STR_PAD_LEFT);
                cleanup_expired_tokens();
                $copyToken = bin2hex(random_bytes(32));
                $expires = time() + 300;
                $tokenPath = SENTRYIQ_DATA_DIR . '/token_' . $copyToken . '.json';
                $tokenJson = json_encode(['code'=>$twoFaCode,'expires'=>$expires], JSON_UNESCAPED_SLASHES);

                if (!is_string($tokenJson) || !sentryiq_create_private_token_file($tokenPath, $tokenJson)) {
                    $decryption_failed = true;
                } else {
                        $_SESSION['pending_key'] = $unlocked['key'];
                        $_SESSION['pending_username'] = $username;
                        $_SESSION['two_fa_code'] = $twoFaCode;
                        $_SESSION['copy_code_token'] = $copyToken;
                        $_SESSION['pending_started_at'] = time();
                        $_SESSION['two_fa_attempts'] = 0;

                        $copyUrl = $baseUrl . '/diagnostics/copy-code.php#t=' . rawurlencode($copyToken);
                        $safeCopyUrl = htmlspecialchars($copyUrl, ENT_QUOTES, 'UTF-8');
                        $safeCode = htmlspecialchars($twoFaCode, ENT_QUOTES, 'UTF-8');
                        $htmlMessage = '<html><body style="margin:0;padding:30px;background:#f4f6f9;font-family:Arial,sans-serif;"><div style="max-width:500px;margin:0 auto;background:#fff;padding:30px;border-radius:8px;border:1px solid #e1e4e8;"><h2 style="color:#1a1a1a;">🔒 SentryIQ Vault Access</h2><p>Your temporary verification code is:</p><div style="font-size:34px;font-weight:bold;letter-spacing:7px;margin:25px 0;color:#0066cc;">' . $safeCode . '</div><p>This code expires in <strong>5 minutes</strong>.</p><p><a href="' . $safeCopyUrl . '" style="display:inline-block;background:#0066cc;color:#fff;text-decoration:none;padding:12px 24px;border-radius:5px;font-weight:bold;">📋 Copy Code</a></p><p style="font-size:12px;color:#777;">If you did not request access, ignore this message.</p></div></body></html>';

                        $host = parse_url($baseUrl, PHP_URL_HOST);
                        $sender = 'security@' . $host;
                        $headers = "MIME-Version: 1.0\r\n" .
                            "Content-Type: text/html; charset=UTF-8\r\n" .
                            "From: SentryIQ Security <" . $sender . ">\r\n" .
                            "Reply-To: " . $sender . "\r\n";

                        if (!mail($email, 'SentryIQ Vault Access: 2FA Code', $htmlMessage, $headers)) {
                            sentryiq_clear_pending_auth();
                            @unlink($tokenPath);
                            log_security_event('EMAIL_SERVER_REJECTED_SEND', $ip, $username, ['stage'=>'master_password']);
                            $decryption_failed = true;
                        } else {
                            log_security_event('2FA_CHALLENGE_SENT', $ip, $username, ['stage'=>'master_password']);
                        }
                }
            }
        }
    }
}

if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['login_step_2'])) {
    sentryiq_require_csrf();

    $ip = get_visitor_ip();
    $username = (string)($_SESSION['pending_username'] ?? 'unknown');

    if (sentryiq_pending_auth_expired()) {
        sentryiq_clear_pending_auth();
        log_security_event('EXPIRED_2FA_ATTEMPT', $ip, $username, ['stage'=>'2fa']);
        $error_step_2 = 'Verification window expired. Restart the login process.';
    } elseif (sentryiq_throttle_blocked('2fa', $ip, 5, 900)) {
        sentryiq_clear_pending_auth();
        $error_step_2 = 'Too many verification failures. Restart the login process later.';
    } else {
        $codeInput = sentryiq_bounded_post_string($_POST, 'verification_code', 16);
        $code = $codeInput === false ? false : sentryiq_normalize_2fa_code($codeInput);
        $expected = (string)($_SESSION['two_fa_code'] ?? '');
        if ($code !== false && $expected !== '' && hash_equals($expected, $code)) {
            $key = (string)$_SESSION['pending_key'];
            sentryiq_throttle_clear('2fa', $ip);
            if (($_SESSION['browser_auth_migration'] ?? false) === true) {
                sentryiq_complete_browser_auth_migration($key, $username);
            }
            sentryiq_mark_authenticated($key, $username);
            log_security_event('SUCCESSFUL_VAULT_LOGIN', $ip, $username, ['stage'=>'2fa']);
            header('Location: welcome.php');
            exit;
        }

        $attempts = (int)($_SESSION['two_fa_attempts'] ?? 0) + 1;
        $_SESSION['two_fa_attempts'] = $attempts;
        sentryiq_throttle_failure('2fa', $ip, 5, 900, 900);
        log_security_event('FAILED_2FA_CODE', $ip, $username, ['stage'=>'2fa']);
        $error_step_2 = $attempts >= 5 ? 'Too many verification failures. Restart the login process later.' : 'Invalid verification code.';
    }
}
