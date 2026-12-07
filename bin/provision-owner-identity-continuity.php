<?php

declare(strict_types=1);

use SentryIQ\Security\OwnerIdentityContinuityStore;

if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit(1);
}

require_once dirname(__DIR__) . '/app/Security/SecurityBootstrap.php';
require_once dirname(__DIR__) . '/app/Security/OwnerIdentityContinuityStore.php';

function continuityProvisionFail(string $message): never
{
    fwrite(STDERR, "Owner continuity provisioning FAILED: {$message}\n");
    exit(1);
}

$dataDirectory = sentryiq_data_dir();
if ($dataDirectory === '' || !is_dir($dataDirectory) || is_link($dataDirectory)
    || (((fileperms($dataDirectory) ?: 0) & 0077) !== 0)
    || !sentryiq_path_is_outside_document_root($dataDirectory)) {
    continuityProvisionFail('private data directory is missing, unsafe, or web-accessible.');
}

$runtimePath = $dataDirectory . '/bootstrap-runtime.php';
if (is_link($runtimePath) || !is_file($runtimePath)
    || (((fileperms($runtimePath) ?: 0) & 0777) !== 0600)) {
    continuityProvisionFail('runtime configuration must be a regular file with mode 0600.');
}

$username = getenv('SENTRYIQ_OWNER_USERNAME');
if (!is_string($username) || $username === '' || strlen($username) > 256) {
    continuityProvisionFail('set SENTRYIQ_OWNER_USERNAME to the authenticated account being provisioned.');
}

try {
    $runtime = require $runtimePath;
    if (!is_array($runtime) || !is_callable($runtime['resolve_owner_id'] ?? null)) {
        continuityProvisionFail('trusted account-to-owner mapping is not configured.');
    }
    $ownerId = ($runtime['resolve_owner_id'])($username);
    if (!is_string($ownerId) || !preg_match('/^[A-Za-z0-9._:-]{1,256}$/D', $ownerId)) {
        continuityProvisionFail('account mapping did not return a valid immutable owner ID.');
    }
    $record = (new OwnerIdentityContinuityStore($dataDirectory))->provisionOwner($ownerId, time());
    fwrite(STDOUT, "Provisioned owner continuity state: {$record['state']} (sequence {$record['sequence']}).\n");
} catch (Throwable) {
    continuityProvisionFail('provisioning failed; inspect protected server logs for details.');
}
