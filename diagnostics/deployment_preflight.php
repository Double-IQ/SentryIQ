<?php

declare(strict_types=1);

/**
 * Standalone, one-time cPanel PHP web-SAPI preflight.
 * This file is intentionally self-contained so it can be uploaded alone
 * before the full application release. Never prints or logs either token.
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
        'owner_token' => false,
        'storage_path' => false,
        'storage_permissions' => false,
        'private_write_read_delete' => false,
        'one_time_claim' => false,
    ];

    $result['https'] = (($server['HTTPS'] ?? '') === 'on')
        || (string)($server['SERVER_PORT'] ?? '') === '443';
    $root = realpath($documentRoot);
    $result['document_root'] = $root !== false && is_dir($root)
        && rtrim($root, DIRECTORY_SEPARATOR) === rtrim($documentRoot, DIRECTORY_SEPARATOR);
    if (!$result['https'] || !$result['document_root']) return $result;

    $result['owner_token'] = preg_match('/\\A[A-Za-z0-9_-]{32,128}\\z/', $configuredToken) === 1
        && preg_match('/\\A[A-Za-z0-9_-]{32,128}\\z/', $providedToken) === 1
        && hash_equals($configuredToken, $providedToken);
    if (!$result['owner_token']) return $result;

    $configuredPath = trim((string)(getenv('SENTRYIQ_DATA_DIR') ?: ($server['SENTRYIQ_DATA_DIR'] ?? '')));
    if ($configuredPath === '' || !str_starts_with($configuredPath, '/') || str_contains($configuredPath, "\0")) return $result;
    foreach (explode('/', $configuredPath) as $part) {
        if ($part === '.' || $part === '..') return $result;
    }
    $configuredPath = rtrim($configuredPath, '/');
    if ($configuredPath === '' || preg_match('#/(public_html|htdocs|www)(/|$)#i', $configuredPath)) return $result;

    $parent = dirname($configuredPath);
    $realParent = realpath($parent);
    if ($realParent === false || rtrim($realParent, '/') !== rtrim($parent, '/')
        || rtrim($realParent, '/') !== rtrim(dirname($root), '/')
        || is_link($configuredPath)) return $result;

    if (!is_dir($configuredPath) && !@mkdir($configuredPath, 0700, false)) return $result;
    clearstatcache(true, $configuredPath);
    $realStorage = realpath($configuredPath);
    $result['storage_path'] = $realStorage !== false && !is_link($configuredPath)
        && rtrim($realStorage, '/') === rtrim($configuredPath, '/')
        && dirname($realStorage) === dirname($root)
        && !str_starts_with($realStorage, rtrim($root, '/') . '/');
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

    $claim = @fopen($claimPath, 'x');
    if ($claim === false) return $result;
    @chmod($claimPath, 0600);
    fwrite($claim, "completed\\n");
    fflush($claim);
    fclose($claim);
    $result['one_time_claim'] = true;

    return $result;
}

if (!defined('SENTRYIQ_PREFLIGHT_TEST')) {
    header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
    header('Pragma: no-cache');
    header('Expires: 0');
    header('X-Content-Type-Options: nosniff');
    header('Referrer-Policy: no-referrer');

    if (($_SERVER['REQUEST_METHOD'] ?? '') === 'GET') {
        header('Content-Type: text/html; charset=utf-8');
        $action = htmlspecialchars((string)($_SERVER['SCRIPT_NAME'] ?? ''), ENT_QUOTES, 'UTF-8');
        echo '<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            . '<title>SentryIQ hosting preflight</title><body><main><h1>SentryIQ hosting preflight</h1>'
            . '<p>Enter the owner installation token configured in cPanel. It is sent in the POST body, never in the URL.</p>'
            . '<form method="post" action="' . $action . '" autocomplete="off">'
            . '<label>Owner installation token <input type="password" name="owner_token" minlength="32" maxlength="128" autocomplete="off" required></label>'
            . '<button type="submit">Run one-time preflight</button></form></main></body></html>';
        exit;
    }

    if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
        http_response_code(405);
        header('Allow: GET, POST');
        exit("Method not allowed.\\n");
    }

    $configuredToken = trim((string)(getenv('SENTRYIQ_INSTALL_TOKEN') ?: ($_SERVER['SENTRYIQ_INSTALL_TOKEN'] ?? '')));
    $providedToken = (string)($_POST['owner_token'] ?? '');
    $results = sentryiq_run_deployment_preflight(
        $_SERVER,
        $configuredToken,
        $providedToken,
        (string)($_SERVER['DOCUMENT_ROOT'] ?? '')
    );

    // A valid owner attempt consumes this temporary endpoint even on failure.
    // The private completion marker is created only after every check passes.
    if (($results['owner_token'] ?? false) === true) @unlink(__FILE__);

    header('Content-Type: text/plain; charset=utf-8');
    $labels = [
        'https' => 'HTTPS',
        'document_root' => 'Canonical document root',
        'owner_token' => 'Owner token',
        'storage_path' => 'Private sibling storage path',
        'storage_permissions' => 'Private directory permissions (0700)',
        'private_write_read_delete' => 'PHP private write/read/delete',
        'one_time_claim' => 'One-time execution claim',
    ];
    $passed = !in_array(false, $results, true);
    http_response_code($passed ? 200 : 503);
    foreach ($labels as $key => $label) {
        echo $label . ': ' . (($results[$key] ?? false) ? 'PASS' : 'FAIL') . "\\n";
    }
    echo $passed
        ? "Preflight passed. The temporary PHP endpoint self-deleted.\\n"
        : "Preflight failed. A valid owner attempt consumed this endpoint; correct the setting and upload a fresh copy.\\n";
}
