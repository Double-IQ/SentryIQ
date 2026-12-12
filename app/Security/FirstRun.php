<?php

declare(strict_types=1);

require_once dirname(__DIR__, 2) . '/security_bootstrap.php';
require_once __DIR__ . '/FirstRunPath.php';
require_once __DIR__ . '/BoundedLog.php';
require_once __DIR__ . '/FirstRunInput.php';
sentryiq_security_bootstrap();

$pointerConfigFile = dirname(__DIR__, 2) . '/sentryiq_config.php';
if (is_file($pointerConfigFile)) {
    http_response_code(404);
    exit('Not found.');
}

function first_run_data_dir(): string
{
    return sentryiq_first_run_configured_data_dir();
}

function first_run_base_url(): string
{
    $host = trim((string)($_SERVER['SERVER_NAME'] ?? ''));
    if ($host === '' || !preg_match('/^[A-Za-z0-9.-]+$/', $host)) return '';
    if (PHP_SAPI !== 'cli' && (($_SERVER['HTTPS'] ?? '') !== 'on' && (string)($_SERVER['SERVER_PORT'] ?? '') !== '443')) return '';
    $path = rtrim(str_replace('\\', '/', dirname((string)($_SERVER['SCRIPT_NAME'] ?? ''))), '/');
    return 'https://' . $host . ($path === '/' ? '' : $path);
}

function first_run_log(string $stage, array $details = []): void
{
    $dir = first_run_data_dir();
    if (!is_dir($dir)) return;
    $record = ['timestamp' => date('c'), 'stage' => $stage, 'php_version' => PHP_VERSION, 'sapi' => PHP_SAPI];
    foreach ($details as $key => $value) if (is_scalar($value) || $value === null) $record[$key] = $value;
    $path = $dir . '/install_debug.log';
    $line = json_encode($record, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    if (is_string($line)) { try { \SentryIQ\Security\BoundedLog::append($path, $line . PHP_EOL); } catch (Throwable) {} }
}

function first_run_prepare_dir(string $dir): bool
{
    if ($dir === '' || !str_starts_with($dir, '/') || str_contains($dir, "..")) return false;
    if (preg_match('#/(public_html|htdocs|www)(/|$)#i', $dir)) return false;
    if (!sentryiq_first_run_path_is_safe_candidate($dir)) return false;
    if (is_link($dir)) return false;
    if (!is_dir($dir) && !@mkdir($dir, 0700, false)) return false;
    if (!sentryiq_path_is_outside_document_root($dir)) return false;
    @chmod($dir, 0700);
    clearstatcache(true, $dir);
    $perms = @fileperms($dir);
    if (!is_dir($dir) || $perms === false || (($perms & 0x01ff) !== 0700)) return false;
    $probe = $dir . '/.sentryiq_probe_' . bin2hex(random_bytes(8));
    if (@file_put_contents($probe, 'ok', LOCK_EX) !== 2) { @unlink($probe); return false; }
    @unlink($probe);
    return true;
}

function first_run_write_config(string $path, string $username, string $email, string $baseUrl, string $dir): bool
{
    $config = "<?php\nreturn [\n" .
        "    'installed' => true,\n" .
        "    'username' => " . var_export($username, true) . ",\n" .
        "    'two_fa_email' => " . var_export($email, true) . ",\n" .
        "    'base_url' => " . var_export($baseUrl, true) . ",\n" .
        "    'data_dir' => " . var_export($dir, true) . ",\n" .
        "    'sigstore_vendor_autoload' => " . var_export($dir . '/sigstore-vendor/vendor/autoload.php', true) . ",\n" .
        "    'two_fa_token_expiry' => 300,\n];\n";
    return @file_put_contents($path, $config, LOCK_EX) !== false && @chmod($path, 0600);
}

function first_run_cleanup(): bool
{
    $dir = dirname(__DIR__, 2) . '/runtime';
    if (!is_dir($dir)) return true;

    foreach (['vault_engine.php', 'email_template.php', 'vault_icon_cache.php', 'VaultKdfPolicy.php'] as $name) {
        $path = $dir . '/' . $name;
        if (is_file($path) && !@unlink($path)) return false;
    }

    $remaining = array_values(array_diff(@scandir($dir) ?: [], ['.', '..']));
    return $remaining === [] ? @rmdir($dir) : false;
}

$directory = first_run_data_dir();
$baseUrl = first_run_base_url();
$installToken = sentryiq_first_run_configured_install_token();
$error = $installToken === '' ? 'SentryIQ owner installation token is not configured by the hosting environment.' : '';
first_run_log('FIRST_RUN_PAGE_LOADED', ['data_dir_configured' => $directory !== '', 'base_url_detected' => $baseUrl !== '']);

if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['complete_first_run'])) {
    sentryiq_require_csrf();
    $usernameInput = \\SentryIQ\\Security\\FirstRunInput::boundedString($_POST, 'setup_username', 64);
    $emailInput = \\SentryIQ\\Security\\FirstRunInput::boundedString($_POST, 'setup_email', 254);
    $tokenInput = \\SentryIQ\\Security\\FirstRunInput::boundedString($_POST, 'setup_install_token', 128);
    $inputFieldsValid = $usernameInput !== false && $emailInput !== false && $tokenInput !== false;
    $username = $usernameInput === false ? '' : trim($usernameInput);
    $email = $emailInput === false ? '' : trim($emailInput);
    $providedInstallToken = $tokenInput === false ? '' : $tokenInput;

    $sourcePrivateDir = dirname(__DIR__, 2) . '/runtime';
    if (!$inputFieldsValid) $error = 'Setup fields must be plain text and within their size limits.';
    elseif ($installToken === '') $error = 'SentryIQ owner installation token is not configured by the hosting environment.';
    elseif (!sentryiq_first_run_install_token_is_valid($providedInstallToken, $installToken)) $error = 'The owner installation token is invalid.';
    elseif ($directory === '') $error = 'SentryIQ secure storage is not configured by the hosting environment.';
    elseif (!preg_match('/^[A-Za-z0-9._-]{2,64}$/', $username)) $error = 'Please enter a valid administrator username.';
    elseif (!filter_var($email, FILTER_VALIDATE_EMAIL)) $error = 'Please enter a valid 2FA email address.';
    elseif ($baseUrl === '') $error = 'SentryIQ could not determine its HTTPS application URL.';
    elseif (!first_run_prepare_dir($directory)) $error = 'SentryIQ could not prepare secure storage.';
    elseif (!is_file($sourcePrivateDir . '/vault_engine.php') || !is_file($sourcePrivateDir . '/email_template.php') || !is_file($sourcePrivateDir . '/vault_icon_cache.php') || !is_file($sourcePrivateDir . '/VaultKdfPolicy.php')) $error = 'SentryIQ installation files are incomplete.';
    else {
        $engineTarget = $directory . '/vault_engine.php';
        $templateTarget = $directory . '/email_template.php';
        $iconCacheTarget = $directory . '/vault_icon_cache.php';
        $kdfPolicyTarget = $directory . '/VaultKdfPolicy.php';
        $secureConfig = $directory . '/sentryiq_config.php';
        $pointerConfig = "<?php\nreturn [\n    'data_dir' => " . var_export($directory, true) . ",\n    'base_url' => " . var_export($baseUrl, true) . ",\n];\n";
        try {
            @unlink($engineTarget); @unlink($templateTarget); @unlink($iconCacheTarget); @unlink($kdfPolicyTarget);
            if (!@copy($sourcePrivateDir . '/vault_engine.php', $engineTarget)) throw new RuntimeException('runtime_copy_failed');
            if (!@copy($sourcePrivateDir . '/email_template.php', $templateTarget)) throw new RuntimeException('template_copy_failed');
            if (!@copy($sourcePrivateDir . '/vault_icon_cache.php', $iconCacheTarget)) throw new RuntimeException('icon_cache_copy_failed');
            if (!@copy($sourcePrivateDir . '/VaultKdfPolicy.php', $kdfPolicyTarget)) throw new RuntimeException('kdf_policy_copy_failed');
            @chmod($engineTarget, 0600); @chmod($templateTarget, 0600); @chmod($iconCacheTarget, 0600); @chmod($kdfPolicyTarget, 0600);
            if (!first_run_write_config($secureConfig, $username, $email, $baseUrl, $directory)) throw new RuntimeException('secure_config_failed');

            clearstatcache(true, $engineTarget);
            if (function_exists('opcache_invalidate')) @opcache_invalidate($engineTarget, true);

            require_once $engineTarget;
            require_once $iconCacheTarget;
            if (!ensure_sentryiq_data_directory()) throw new RuntimeException('secure_runtime_verification_failed');
            if (is_file($directory . '/passwords.enc') || is_link($directory . '/passwords.enc') || is_file(vault_browser_auth_verifier_path()) || is_link(vault_browser_auth_verifier_path())) {
                throw new RuntimeException('vault_already_initialized');
            }
            if (@file_put_contents($pointerConfigFile, $pointerConfig, LOCK_EX) === false || !@chmod($pointerConfigFile, 0600)) {
                throw new RuntimeException('pointer_config_failed');
            }
            $pointerConfigLoaded = false;
            if (is_file($pointerConfigFile) && !is_link($pointerConfigFile) && is_readable($pointerConfigFile)) {
                try {
                    $pointerLoaded = require $pointerConfigFile;
                    $pointerConfigLoaded = is_array($pointerLoaded)
                        && rtrim((string)($pointerLoaded['data_dir'] ?? ''), '/') === rtrim($directory, '/')
                        && trim((string)($pointerLoaded['base_url'] ?? '')) === trim($baseUrl);
                } catch (Throwable) {
                    $pointerConfigLoaded = false;
                }
            }
            if (!$pointerConfigLoaded) throw new RuntimeException('pointer_config_verification_failed');
            if (!first_run_cleanup()) throw new RuntimeException('first_run_cleanup_failed');

            if (!session_regenerate_id(true)) throw new RuntimeException('setup_session_rotation_failed');
            $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
            $_SESSION['first_run_setup_pending'] = true;
            $_SESSION['first_run_setup_username'] = $username;
            $_SESSION['first_run_setup_email'] = $email;
            first_run_log('INSTALL_RUNTIME_READY_FOR_BROWSER_CRYPTO', ['format_version' => SENTRYIQ_VAULT_VERSION]);
            @unlink($directory . '/install_debug.log');
            header('Location: vault_browser_setup.php');
            exit;
        } catch (Throwable $exception) {
            first_run_log('INSTALL_FAILED', ['exception_class' => $exception::class, 'failure' => $exception->getMessage(), 'line' => $exception->getLine()]);
            @unlink($secureConfig);
            @unlink($pointerConfigFile);
            $error = 'SentryIQ could not prepare the secure runtime. [' . $exception->getMessage() . ']';
        }
    }
}

$csrf = sentryiq_csrf_token();
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>SentryIQ First-Run Setup</title>
<link rel="stylesheet" href="assets/css/sentryiq.css">
</head>
<body>
<div class="box">
    <h2>🛡️ SentryIQ Secure Setup</h2>
    <?php if ($error !== ''): ?><p class="error"><?php echo htmlspecialchars($error, ENT_QUOTES, 'UTF-8'); ?></p><?php endif; ?>
    <form method="POST" autocomplete="off">
        <input type="hidden" name="csrf_token" value="<?php echo htmlspecialchars($csrf, ENT_QUOTES, 'UTF-8'); ?>">
        <div class="form-group"><label>Owner Installation Token:</label><input type="password" name="setup_install_token" maxlength="128" class="input-field" autocomplete="off" required></div>
        <div class="form-group"><label>Administrator Username:</label><input type="text" name="setup_username" maxlength="64" class="input-field" required></div>
        <div class="form-group"><label>2FA Email Address:</label><input type="email" name="setup_email" maxlength="254" class="input-field" required></div>
        <p class="first-run-note">Your master password, recovery key and Vault encryption keys are created in your browser. They are never submitted to PHP. The encrypted Vault is stored outside the public web root.</p>
        <button type="submit" name="complete_first_run" class="btn btn-primary">Prepare Secure Installation</button>
    </form>
</div>
</body>
</html>
