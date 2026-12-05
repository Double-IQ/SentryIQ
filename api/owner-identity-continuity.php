<?php

declare(strict_types=1);

use SentryIQ\\Security\\OwnerIdentityActivationProofVerifier;
use SentryIQ\\Security\\OwnerIdentityContinuityApi;
use SentryIQ\\Security\\OwnerIdentityContinuityStore;

require_once dirname(__DIR__) . '/app/Security/SecurityBootstrap.php';
require_once dirname(__DIR__) . '/app/Security/OwnerIdentityContinuityStore.php';
require_once dirname(__DIR__) . '/app/Security/OwnerIdentityContinuityApi.php';
require_once dirname(__DIR__) . '/app/Security/OwnerIdentityActivationProofVerifier.php';

sentryiq_security_bootstrap();
sentryiq_require_fresh_auth();

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
header('Pragma: no-cache');

function owner_identity_continuity_respond(int $status, array $payload): never
{
    http_response_code($status);
    echo json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
    exit;
}

$dataDirectory = sentryiq_data_dir();
if ($dataDirectory === '') owner_identity_continuity_respond(503, ['error' => 'identity_continuity_unavailable']);
$runtimePath = $dataDirectory . '/bootstrap-runtime.php';
$registryDirectory = $dataDirectory . '/identity-continuity';
if (is_link($runtimePath) || !is_file($runtimePath)
    || (((fileperms($runtimePath) ?: 0) & 0077) !== 0)
    || is_link($registryDirectory) || !is_dir($registryDirectory)
    || (((fileperms($registryDirectory) ?: 0) & 0077) !== 0)) {
    owner_identity_continuity_respond(503, ['error' => 'identity_continuity_not_provisioned']);
}

try {
    $runtime = require $runtimePath;
    if (!is_array($runtime)
        || !is_callable($runtime['resolve_owner_id'] ?? null)
        || !is_callable($runtime['sign_identity_continuity_response'] ?? null)
        || !is_callable($runtime['verify_platform_identity_evidence'] ?? null)) {
        owner_identity_continuity_respond(503, ['error' => 'identity_continuity_runtime_invalid']);
    }
    $sessionUser = $_SESSION['app_username'] ?? null;
    if (!is_string($sessionUser) || $sessionUser === '') owner_identity_continuity_respond(403, ['error' => 'authentication_required']);
    $ownerId = ($runtime['resolve_owner_id'])($sessionUser);
    if (!is_string($ownerId) || !preg_match('/^[A-Za-z0-9._:-]{1,256}$/D', $ownerId)) {
        owner_identity_continuity_respond(403, ['error' => 'owner_binding_unavailable']);
    }

    $api = new OwnerIdentityContinuityApi(
        new OwnerIdentityContinuityStore($registryDirectory),
        $ownerId,
        $runtime['sign_identity_continuity_response'],
        new OwnerIdentityActivationProofVerifier($runtime['verify_platform_identity_evidence'])
    );
    if ($_SERVER['REQUEST_METHOD'] === 'GET') owner_identity_continuity_respond(200, $api->status(time()));
    if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
        header('Allow: GET, POST');
        owner_identity_continuity_respond(405, ['error' => 'method_not_allowed']);
    }
    sentryiq_require_csrf();
    $rawBody = file_get_contents('php://input');
    if (!is_string($rawBody) || $rawBody === '' || strlen($rawBody) > 32768) {
        owner_identity_continuity_respond(413, ['error' => 'request_too_large']);
    }
    $request = json_decode($rawBody, true, 16, JSON_THROW_ON_ERROR);
    if (!is_array($request) || !is_string($request['action'] ?? null)) {
        owner_identity_continuity_respond(400, ['error' => 'invalid_request']);
    }
    if ($request['action'] === 'reserve') owner_identity_continuity_respond(200, $api->reserve(time()));
    if ($request['action'] === 'activate') {
        if (!is_string($request['reservation_id'] ?? null) || !is_array($request['proof'] ?? null)) {
            owner_identity_continuity_respond(400, ['error' => 'invalid_activation_proof']);
        }
        owner_identity_continuity_respond(200, $api->activate($request['reservation_id'], $request['proof'], time()));
    }
    owner_identity_continuity_respond(400, ['error' => 'unknown_action']);
} catch (Throwable $error) {
    error_log('SentryIQ owner identity continuity API failure: ' . $error::class . ': ' . $error->getMessage());
    owner_identity_continuity_respond(400, ['error' => 'identity_continuity_validation_failed']);
}
