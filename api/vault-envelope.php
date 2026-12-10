<?php

declare(strict_types=1);

require_once dirname(__DIR__) . '/app/Security/SecurityBootstrap.php';
require_once dirname(__DIR__) . '/app/Vault/CiphertextEnvelopeStore.php';

use SentryIQ\Vault\CiphertextEnvelopeStore;

sentryiq_security_bootstrap();
if (!isset($_SESSION['master_key']) || !is_string($_SESSION['master_key']) || strlen($_SESSION['master_key']) !== 32) {
    vault_envelope_respond(403, ['error' => 'authentication_required']);
}

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
header('Pragma: no-cache');
header('Vary: Cookie');

function vault_envelope_respond(int $status, array $payload): never
{
    http_response_code($status);
    echo json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
    exit;
}

$dataDirectory = sentryiq_data_dir();
$sessionUser = $_SESSION['app_username'] ?? null;
if ($dataDirectory === '' || !is_string($sessionUser) || trim($sessionUser) === '') {
    vault_envelope_respond(503, ['error' => 'vault_transport_unavailable']);
}

try {
    $store = new CiphertextEnvelopeStore($dataDirectory);
    if ($_SERVER['REQUEST_METHOD'] === 'GET') {
        $snapshot = $store->read();
        vault_envelope_respond(200, [
            'protocol' => 'SENTRYIQ-VAULT-CIPHERTEXT-V1',
            'revision' => $snapshot['revision'],
            'envelope' => $snapshot['envelope'],
            'csrf_token' => sentryiq_csrf_token(),
        ]);
    }

    if ($_SERVER['REQUEST_METHOD'] !== 'PUT') {
        header('Allow: GET, PUT');
        vault_envelope_respond(405, ['error' => 'method_not_allowed']);
    }

    $provided = trim((string)($_SERVER['HTTP_X_CSRF_TOKEN'] ?? ''));
    $expected = (string)($_SESSION['csrf_token'] ?? '');
    if ($provided === '' || $expected === '' || !hash_equals($expected, $provided)) {
        vault_envelope_respond(403, ['error' => 'csrf_validation_failed']);
    }

    $contentLength = (int)($_SERVER['CONTENT_LENGTH'] ?? 0);
    if ($contentLength <= 0 || $contentLength > CiphertextEnvelopeStore::MAX_ENVELOPE_BYTES + 4096) {
        vault_envelope_respond(413, ['error' => 'request_too_large']);
    }
    $raw = file_get_contents('php://input', false, null, 0, CiphertextEnvelopeStore::MAX_ENVELOPE_BYTES + 4097);
    if (!is_string($raw) || $raw === '' || strlen($raw) > CiphertextEnvelopeStore::MAX_ENVELOPE_BYTES + 4096) {
        vault_envelope_respond(413, ['error' => 'request_too_large']);
    }
    try {
        $request = json_decode($raw, true, 20, JSON_THROW_ON_ERROR);
    } catch (JsonException) {
        vault_envelope_respond(400, ['error' => 'invalid_json']);
    }
    $requestKeys = is_array($request) ? array_keys($request) : [];
    sort($requestKeys);
    if (!is_array($request) || $requestKeys !== ['envelope', 'revision']
        || !is_string($request['revision'] ?? null) || !is_array($request['envelope'] ?? null)) {
        vault_envelope_respond(400, ['error' => 'invalid_request']);
    }
    try {
        $result = $store->replace($request['envelope'], $request['revision']);
    } catch (RuntimeException $error) {
        if ($error->getMessage() === 'revision_conflict') {
            vault_envelope_respond(409, ['error' => 'revision_conflict']);
        }
        throw $error;
    }
    vault_envelope_respond(200, ['protocol' => 'SENTRYIQ-VAULT-CIPHERTEXT-V1', 'revision' => $result['revision']]);
} catch (Throwable $error) {
    error_log('SentryIQ ciphertext Vault API failure: ' . $error::class . ': ' . $error->getMessage());
    vault_envelope_respond(400, ['error' => 'vault_envelope_rejected']);
}
