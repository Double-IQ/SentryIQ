<?php

declare(strict_types=1);

require_once __DIR__ . '/FirstRunPath.php';

/**
 * Perform a one-time, owner-authorized PHP web-SAPI storage preflight.
 * The caller is responsible for enforcing POST and deleting its endpoint.
 *
 * @return array<string, bool>
 */
function sentryiq_run_deployment_preflight(
    array $server,
    string $configuredToken,
    string $providedToken,
    string $documentRoot
): array {
    $result = [
        'https' => false,
        'document_root' => false,
        'storage_path' => false,
        'storage_permissions' => false,
        'private_write_read_delete' => false,
        'owner_token' => false,
        'one_time_claim' => false,
    ];

    $https = (($server['HTTPS'] ?? '') === 'on') || (string)($server['SERVER_PORT'] ?? '') === '443';
    $result['https'] = $https;

    $root = realpath($documentRoot);
    $result['document_root'] = $root !== false && is_dir($root)
        && rtrim($root, DIRECTORY_SEPARATOR) === rtrim($documentRoot, DIRECTORY_SEPARATOR);
    if (!$result['document_root'] || !$https) return $result;

    $validConfigured = preg_match('/\\A[A-Za-z0-9_-]{32,128}\\z/', $configuredToken) === 1;
    $result['owner_token'] = $validConfigured
        && sentryiq_first_run_install_token_is_valid($providedToken, $configuredToken);
    if (!$result['owner_token']) return $result;

    $configuredPath = sentryiq_first_run_configured_data_dir($server, null);
    if ($configuredPath === '' || !sentryiq_first_run_path_is_safe_candidate($configuredPath, $root)) return $result;

    if (!is_dir($configuredPath) && !@mkdir($configuredPath, 0700, false)) return $result;
    clearstatcache(true, $configuredPath);

    $realStorage = realpath($configuredPath);
    $rootPrefix = rtrim($root, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR;
    $result['storage_path'] = $realStorage !== false
        && !is_link($configuredPath)
        && rtrim($realStorage, DIRECTORY_SEPARATOR) === rtrim($configuredPath, DIRECTORY_SEPARATOR)
        && !str_starts_with($realStorage, $rootPrefix)
        && dirname($realStorage) === dirname($root);

    if (!$result['storage_path']) return $result;

    @chmod($configuredPath, 0700);
    clearstatcache(true, $configuredPath);
    $permissions = @fileperms($configuredPath);
    $result['storage_permissions'] = $permissions !== false && (($permissions & 0777) === 0700);
    if (!$result['storage_permissions']) return $result;

    $claimPath = $configuredPath . '/.sentryiq-deployment-preflight-completed';
    if (file_exists($claimPath) || is_link($claimPath)) return $result;

    $probePath = $configuredPath . '/.sentryiq-preflight-' . bin2hex(random_bytes(16));
    $payload = bin2hex(random_bytes(32));
    $written = @file_put_contents($probePath, $payload, LOCK_EX);
    if ($written === strlen($payload)) {
        $readBack = @file_get_contents($probePath);
        $deleted = @unlink($probePath);
        $result['private_write_read_delete'] = is_string($readBack)
            && hash_equals($payload, $readBack) && $deleted && !file_exists($probePath);
    } else {
        @unlink($probePath);
    }
    if (!$result['private_write_read_delete']) return $result;

    // Claim only after every capability check succeeds, so a corrected host
    // configuration can be rechecked after a failed authorized attempt.
    $claim = @fopen($claimPath, 'x');
    if ($claim === false) return $result;
    @chmod($claimPath, 0600);
    fwrite($claim, "completed\\n");
    fflush($claim);
    fclose($claim);
    $result['one_time_claim'] = true;

    return $result;
}
