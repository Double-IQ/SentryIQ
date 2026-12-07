<?php

declare(strict_types=1);

require_once __DIR__ . '/../app/Security/DeploymentPreflight.php';

function deploymentPreflightAssert(bool $condition, string $message): void
{
    if (!$condition) throw new RuntimeException($message);
}

$fixture = sys_get_temp_dir() . '/sentryiq-preflight-' . bin2hex(random_bytes(8));
$account = $fixture . '/account';
$docroot = $account . '/sentryiq.bichet.co.za';
$private = $account . '/sentryiq-private';
if (!mkdir($docroot, 0700, true)) throw new RuntimeException('Unable to create preflight fixture.');
$token = rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
$server = [
    'HTTPS' => 'on',
    'SERVER_PORT' => '443',
    'SENTRYIQ_DATA_DIR' => $private,
];

try {
    $wrongToken = sentryiq_run_deployment_preflight($server, $token, str_repeat('x', 43), $docroot);
    deploymentPreflightAssert(!$wrongToken['owner_token'], 'A mismatched owner token must be rejected.');

    $passed = sentryiq_run_deployment_preflight($server, $token, $token, $docroot);
    deploymentPreflightAssert($passed['https'], 'HTTPS must be detected.');
    deploymentPreflightAssert($passed['document_root'], 'The canonical document root must pass.');
    deploymentPreflightAssert($passed['owner_token'], 'The valid owner token must pass.');
    deploymentPreflightAssert($passed['storage_path'], 'The private sibling directory must pass.');
    deploymentPreflightAssert($passed['storage_permissions'], 'Private storage must be mode 0700.');
    deploymentPreflightAssert($passed['private_write_read_delete'], 'PHP must write, read, and delete a probe.');
    deploymentPreflightAssert($passed['one_time_claim'], 'The one-time claim must be created.');
    deploymentPreflightAssert(is_file($private . '/.sentryiq-deployment-preflight-completed'), 'The replay marker must persist.');

    $replay = sentryiq_run_deployment_preflight($server, $token, $token, $docroot);
    deploymentPreflightAssert(!$replay['one_time_claim'], 'A second authorized attempt must be refused.');

    $insecure = $server;
    $insecure['HTTPS'] = 'off';
    $insecure['SERVER_PORT'] = '80';
    $blocked = sentryiq_run_deployment_preflight($insecure, $token, $token, $docroot);
    deploymentPreflightAssert(!$blocked['storage_path'], 'HTTP must fail closed.');

    $unsafe = $server;
    $unsafe['SENTRYIQ_DATA_DIR'] = $docroot . '/private';
    $blockedPath = sentryiq_run_deployment_preflight($unsafe, $token, $token, $docroot);
    deploymentPreflightAssert(!$blockedPath['storage_path'], 'A path inside the document root must be rejected.');
} finally {
    foreach (glob($private . '/.*') ?: [] as $file) @unlink($file);
    if (is_dir($private)) @rmdir($private);
    @rmdir($docroot);
    @rmdir($account);
    @rmdir($fixture);
}

echo "Deployment preflight tests passed.\\n";
