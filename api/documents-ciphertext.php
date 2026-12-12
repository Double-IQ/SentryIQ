<?php

declare(strict_types=1);

require_once dirname(__DIR__) . '/app/Security/SecurityBootstrap.php';
require_once dirname(__DIR__) . '/cloud/Documents/DocumentStore.php';
require_once dirname(__DIR__) . '/cloud/Documents/EncryptedDocumentEnvelope.php';

use SentryIQCloud\Documents\DocumentStore;
use SentryIQCloud\Documents\EncryptedDocumentEnvelope;

sentryiq_security_bootstrap();
sentryiq_require_browser_auth();

header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
header('Pragma: no-cache');
header('X-Content-Type-Options: nosniff');

function sentryiq_docs_cipher_json(int $status, array $payload): never
{
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
    exit;
}

function sentryiq_docs_cipher_csrf(): void
{
    $provided = trim((string)($_SERVER['HTTP_X_CSRF_TOKEN'] ?? ''));
    $expected = (string)($_SESSION['csrf_token'] ?? '');
    if ($provided === '' || $expected === '' || !hash_equals($expected, $provided)) {
        sentryiq_docs_cipher_json(403, ['error' => 'csrf_validation_failed']);
    }
}

function sentryiq_docs_cipher_id(): string
{
    $id = (string)($_GET['id'] ?? '');
    if (!preg_match('/^[a-f0-9]{32}$/', $id)) {
        sentryiq_docs_cipher_json(400, ['error' => 'invalid_document_id']);
    }
    return $id;
}

function sentryiq_docs_cipher_storage(): array
{
    $dataDir = sentryiq_data_dir();
    if ($dataDir === '' || !str_starts_with($dataDir, '/') || is_link($dataDir) || !is_dir($dataDir)) {
        sentryiq_docs_cipher_json(503, ['error' => 'document_storage_unavailable']);
    }
    $root = rtrim($dataDir, '/') . '/documents';
    $files = $root . '/files';
    foreach ([$root, $files] as $directory) {
        if (!is_dir($directory) && !@mkdir($directory, 0700, true) && !is_dir($directory)) {
            sentryiq_docs_cipher_json(503, ['error' => 'document_storage_unavailable']);
        }
        if (is_link($directory) || realpath($directory) !== $directory || (((fileperms($directory) ?: 0) & 0077) !== 0)) {
            sentryiq_docs_cipher_json(503, ['error' => 'document_storage_unsafe']);
        }
    }
    $store = new DocumentStore($root . '/metadata.json');
    return [$store, $files];
}

function sentryiq_docs_cipher_path(string $directory, string $id): string
{
    return $directory . '/' . $id . '.enc';
}

[$store, $filesDirectory] = sentryiq_docs_cipher_storage();
$method = strtoupper((string)($_SERVER['REQUEST_METHOD'] ?? 'GET'));

if ($method === 'GET' && !isset($_GET['id'])) {
    $items = [];
    foreach ($store->all() as $id => $metadata) {
        if (!preg_match('/^[a-f0-9]{32}$/', (string)$id) || !is_array($metadata)
            || ($metadata['encrypted_client_side'] ?? false) !== true
            || !is_array($metadata['envelope'] ?? null)) continue;
        $path = sentryiq_docs_cipher_path($filesDirectory, (string)$id);
        if (is_link($path) || !is_file($path)) continue;
        $items[] = ['id' => $id, 'size' => (int)($metadata['size'] ?? 0), 'created_at' => (int)($metadata['created_at'] ?? 0), 'envelope' => $metadata['envelope']];
    }
    sentryiq_docs_cipher_json(200, ['protocol' => 'SENTRYIQ-DOCUMENT-CIPHERTEXT-V1', 'documents' => $items]);
}

if ($method === 'GET' && isset($_GET['id'])) {
    $id = sentryiq_docs_cipher_id();
    $metadata = $store->all()[$id] ?? null;
    if (!is_array($metadata) || ($metadata['encrypted_client_side'] ?? false) !== true || !is_array($metadata['envelope'] ?? null)) {
        sentryiq_docs_cipher_json(404, ['error' => 'document_not_found']);
    }
    $path = sentryiq_docs_cipher_path($filesDirectory, $id);
    if (is_link($path) || !is_file($path)) sentryiq_docs_cipher_json(404, ['error' => 'document_not_found']);
    $handle = @fopen($path, 'rb');
    if (!is_resource($handle)) sentryiq_docs_cipher_json(404, ['error' => 'document_not_found']);
    $opened = fstat($handle);
    $linked = @lstat($path);
    if (!is_array($opened) || !is_array($linked) || (($linked['mode'] & 0170000) !== 0100000)
        || $opened['dev'] !== $linked['dev'] || $opened['ino'] !== $linked['ino']
        || (((int)$opened['mode'] & 0077) !== 0) || (int)$opened['size'] < 16
        || (int)$opened['size'] > EncryptedDocumentEnvelope::MAX_CIPHERTEXT_BYTES) {
        fclose($handle);
        sentryiq_docs_cipher_json(500, ['error' => 'document_storage_invalid']);
    }
    try {
        $envelope = EncryptedDocumentEnvelope::validate($metadata['envelope'], (int)$opened['size']);
    if (($envelope['object_id'] ?? null) !== $id) throw new RuntimeException('Stored envelope object ID mismatch.');
    } catch (Throwable) {
        fclose($handle);
        sentryiq_docs_cipher_json(500, ['error' => 'document_envelope_invalid']);
    }
    header('Content-Type: application/octet-stream');
    header('Content-Length: ' . (int)$opened['size']);
    header('X-SentryIQ-Document-Envelope: ' . rtrim(strtr(base64_encode(json_encode($envelope, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR)), '+/', '-_'), '='));
    fpassthru($handle);
    fclose($handle);
    exit;
}

if ($method === 'POST') {
    sentryiq_docs_cipher_csrf();
    $id = sentryiq_docs_cipher_id();
    $length = (int)($_SERVER['CONTENT_LENGTH'] ?? 0);
    if ($length < 16 || $length > EncryptedDocumentEnvelope::MAX_CIPHERTEXT_BYTES) {
        sentryiq_docs_cipher_json(413, ['error' => 'ciphertext_size_invalid']);
    }
    $headerEnvelope = (string)($_SERVER['HTTP_X_SENTRYIQ_DOCUMENT_ENVELOPE'] ?? '');
    if ($headerEnvelope === '' || strlen($headerEnvelope) > 8192 || !preg_match('/^[A-Za-z0-9_-]+$/', $headerEnvelope)) {
        sentryiq_docs_cipher_json(400, ['error' => 'envelope_header_invalid']);
    }
    $rawEnvelope = base64_decode(strtr($headerEnvelope, '-_', '+/') . str_repeat('=', (4 - strlen($headerEnvelope) % 4) % 4), true);
    try {
        $envelope = is_string($rawEnvelope) ? json_decode($rawEnvelope, true, 16, JSON_THROW_ON_ERROR) : null;
        if (!is_array($envelope) || ($envelope['object_id'] ?? null) !== $id) throw new RuntimeException('Envelope object id mismatch.');
        $validated = EncryptedDocumentEnvelope::validate($envelope, $length);
    } catch (Throwable) {
        sentryiq_docs_cipher_json(400, ['error' => 'document_envelope_invalid']);
    }
    $existing = $store->all();
    if (isset($existing[$id])) sentryiq_docs_cipher_json(409, ['error' => 'document_already_exists']);
    $target = sentryiq_docs_cipher_path($filesDirectory, $id);
    $temporary = $filesDirectory . '/.upload-' . bin2hex(random_bytes(16));
    $input = @fopen('php://input', 'rb');
    $output = @fopen($temporary, 'xb');
    if (!is_resource($input) || !is_resource($output)) {
        if (is_resource($input)) fclose($input);
        if (is_resource($output)) fclose($output);
        @unlink($temporary);
        sentryiq_docs_cipher_json(503, ['error' => 'document_upload_unavailable']);
    }
    @chmod($temporary, 0600);
    $copied = 0;
    try {
        while (!feof($input)) {
            $chunk = fread($input, 65536);
            if (!is_string($chunk) || ($chunk === '' && !feof($input))) throw new RuntimeException('Upload stream failed.');
            if ($chunk === '') break;
            $copied += strlen($chunk);
            if ($copied > $length || $copied > EncryptedDocumentEnvelope::MAX_CIPHERTEXT_BYTES) throw new RuntimeException('Upload exceeded declared size.');
            $written = 0;
            while ($written < strlen($chunk)) {
                $count = fwrite($output, substr($chunk, $written));
                if (!is_int($count) || $count <= 0) throw new RuntimeException('Ciphertext write failed.');
                $written += $count;
            }
        }
        if ($copied !== $length || !fflush($output)) throw new RuntimeException('Ciphertext upload was incomplete.');
        if (function_exists('fsync') && !@fsync($output)) throw new RuntimeException('Ciphertext sync failed.');
    } catch (Throwable) {
        fclose($input); fclose($output); @unlink($temporary);
        sentryiq_docs_cipher_json(400, ['error' => 'ciphertext_upload_invalid']);
    }
    fclose($input); fclose($output);
    // link() is an atomic create-only commit: a concurrent upload cannot replace
    // an already committed ciphertext for the same opaque object identifier.
    if (is_link($target) || file_exists($target) || !@link($temporary, $target)) {
        @unlink($temporary);
        sentryiq_docs_cipher_json(409, ['error' => 'document_commit_failed']);
    }
    @unlink($temporary);
    @chmod($target, 0600);
    try {
        $store->put($id, ['encrypted_client_side' => true, 'envelope' => $validated, 'size' => $copied, 'created_at' => time()]);
    } catch (Throwable) {
        @unlink($target);
        sentryiq_docs_cipher_json(500, ['error' => 'document_metadata_commit_failed']);
    }
    sentryiq_docs_cipher_json(201, ['protocol' => 'SENTRYIQ-DOCUMENT-CIPHERTEXT-V1', 'id' => $id]);
}

if ($method === 'DELETE') {
    sentryiq_docs_cipher_csrf();
    $id = sentryiq_docs_cipher_id();
    $metadata = $store->all()[$id] ?? null;
    if (!is_array($metadata) || ($metadata['encrypted_client_side'] ?? false) !== true) {
        sentryiq_docs_cipher_json(404, ['error' => 'document_not_found']);
    }
    $path = sentryiq_docs_cipher_path($filesDirectory, $id);
    if (is_link($path) || (file_exists($path) && !is_file($path))) sentryiq_docs_cipher_json(500, ['error' => 'document_storage_invalid']);
    $quarantine = '';
    if (is_file($path)) {
        $quarantine = $filesDirectory . '/.delete-' . bin2hex(random_bytes(16));
        if (!@rename($path, $quarantine)) sentryiq_docs_cipher_json(500, ['error' => 'document_delete_failed']);
    }
    try {
        $store->remove($id);
    } catch (Throwable) {
        if ($quarantine !== '' && !@rename($quarantine, $path)) {
            error_log('SentryIQ encrypted document delete rollback failed for ID ' . $id);
        }
        sentryiq_docs_cipher_json(500, ['error' => 'document_delete_failed']);
    }
    if ($quarantine !== '' && !@unlink($quarantine)) {
        // The object is no longer indexed or reachable through this API. Leave
        // the private quarantine for later cleanup rather than restoring it.
        error_log('SentryIQ encrypted document quarantine cleanup failed for ID ' . $id);
    }
    sentryiq_docs_cipher_json(200, ['protocol' => 'SENTRYIQ-DOCUMENT-CIPHERTEXT-V1', 'deleted' => true]);
}

header('Allow: GET, POST, DELETE');
sentryiq_docs_cipher_json(405, ['error' => 'method_not_allowed']);
