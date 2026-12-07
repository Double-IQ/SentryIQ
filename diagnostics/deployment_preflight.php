<?php

declare(strict_types=1);

require_once dirname(__DIR__) . '/app/Security/DeploymentPreflight.php';

header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
header('Pragma: no-cache');
header('Expires: 0');
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: no-referrer');
header('Content-Type: text/plain; charset=utf-8');

if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    http_response_code(405);
    header('Allow: POST');
    exit("Method not allowed.\\n");
}

$documentRoot = (string)($_SERVER['DOCUMENT_ROOT'] ?? '');
$configuredToken = sentryiq_first_run_configured_install_token();
$providedToken = (string)($_POST['owner_token'] ?? '');

$results = sentryiq_run_deployment_preflight($_SERVER, $configuredToken, $providedToken, $documentRoot);

// A valid owner attempt consumes this endpoint even if a host capability fails.
// Re-upload a fresh copy only after correcting the cPanel setting.
if (($results['owner_token'] ?? false) === true) {
    @unlink(__FILE__);
}

$labels = [
    'https' => 'HTTPS',
    'document_root' => 'Document root',
    'owner_token' => 'Owner token',
    'storage_path' => 'Private storage path',
    'storage_permissions' => 'Private directory permissions',
    'private_write_read_delete' => 'Private write/read/delete',
    'one_time_claim' => 'One-time execution claim',
];
$passed = !in_array(false, $results, true);
http_response_code($passed ? 200 : 503);
foreach ($labels as $key => $label) {
    echo $label . ': ' . (($results[$key] ?? false) ? 'PASS' : 'FAIL') . "\\n";
}
echo $passed ? "Preflight passed. Remove this endpoint if it is still present.\\n" : "Preflight failed. This endpoint has consumed its authorized attempt; correct the host setting and upload a fresh copy.\\n";
