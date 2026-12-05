<?php

declare(strict_types=1);

use SentryIQ\Security\OwnerIdentityContinuityStore;

if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit(1);
}

require_once dirname(__DIR__) . '/app/Security/SecurityBootstrap.php';
require_once dirname(__DIR__) . '/app/Security/OwnerIdentityContinuityStore.php';

sentryiq_security_bootstrap();

if ($argc !== 2 || !is_string($argv[1]) || $argv[1] === '') {
    fwrite(STDERR, "Usage: php bin/provision-owner-identity-continuity.php <authenticated-account-username>\n");
    exit(2);
}

$dataDirectory = sentryiq_data_dir();
if ($dataDirectory === '') {
    fwrite(STDERR, "SentryIQ private data directory is unavailable.\n");
    exit(1);
}
$runtimePath = $dataDirectory . '/bootstrap-runtime.php';
if (is_link($runtimePath) || !is_file($runtimePath)
    || (((fileperms($runtimePath) ?: 0) & 0077) !== 0)) {
    fwrite(STDERR, "Owner bootstrap runtime is not securely provisioned.\n");
    exit(1);
}

try {
    $runtime = require $runtimePath;
    if (!is_array($runtime) || !is_callable($runtime['resolve_owner_id'] ?? null)) {
        throw new RuntimeException('Trusted account-to-owner mapping is not configured.');
    }
    $ownerId = ($runtime['resolve_owner_id'])($argv[1]);
    if (!is_string($ownerId) || !preg_match('/^[A-Za-z0-9._:-]{1,256}$/D', $ownerId)) {
        throw new RuntimeException('The supplied account does not resolve to a valid immutable owner ID.');
    }
    $record = (new OwnerIdentityContinuityStore($dataDirectory))->provisionOwner($ownerId, time());
    fwrite(STDOUT, "Provisioned owner continuity state: {$record['state']} (sequence {$record['sequence']}).\n");
} catch (Throwable $error) {
    fwrite(STDERR, "Owner continuity provisioning failed: " . $error->getMessage() . "\n");
    exit(1);
}
