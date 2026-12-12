<?php

declare(strict_types=1);

require_once dirname(__DIR__) . '/security_bootstrap.php';
require_once dirname(__DIR__) . '/cloud/Documents/DocumentStore.php';

use SentryIQCloud\Documents\DocumentStore;

sentryiq_security_bootstrap();
sentryiq_require_browser_auth();
header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
header('Pragma: no-cache');
header('Vary: Cookie');

function legacy_docs_json(int $status, array $payload): never
{
    header('Content-Type: application/json; charset=utf-8');
    http_response_code($status);
    echo json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
    exit;
}

function legacy_docs_id(mixed $id): string|false
{
    return is_string($id) && preg_match('/^[a-f0-9]{32}$/D', $id) === 1 ? $id : false;
}

function legacy_docs_metadata(array $item, string $path): array
{
    $filename = (string)($item['filename'] ?? '');
    if (!preg_match('/^[a-f0-9]{32}\.[a-z0-9]{1,12}$/D', $filename)
        || is_link($path) || !is_file($path)) throw new RuntimeException('Legacy document path is invalid.');
    $size = filesize($path);
    if (!is_int($size) || $size < 0 || $size > 100 * 1024 * 1024) throw new RuntimeException('Legacy document size is invalid.');
    return [
        'id' => (string)($item['id'] ?? ''),
        'name' => trim((string)($item['original_name'] ?? 'Document')) ?: 'Document',
        'mime' => trim((string)($item['mime'] ?? 'application/octet-stream')) ?: 'application/octet-stream',
        'size' => $size,
        'created_at' => (int)($item['created_at'] ?? filemtime($path)),
        'path' => $path,
    ];
}

$configFile = dirname(__DIR__) . '/sentryiq_config.php';
$config = is_file($configFile) && !is_link($configFile) ? require $configFile : null;
if (!is_array($config)) legacy_docs_json(503, ['error' => 'documents_unavailable']);
$dataDirectory = rtrim((string)($config['data_dir'] ?? ''), '/');
if ($dataDirectory === '' || !str_starts_with($dataDirectory, '/') || is_link($dataDirectory) || !is_dir($dataDirectory)) {
    legacy_docs_json(503, ['error' => 'documents_unavailable']);
}
try {
    $store = new DocumentStore($dataDirectory . '/documents/metadata.json');
} catch (Throwable) {
    legacy_docs_json(503, ['error' => 'documents_unavailable']);
}
$filesDirectory = $dataDirectory . '/documents/files';
if (!is_dir($filesDirectory) || is_link($filesDirectory) || realpath($filesDirectory) !== $filesDirectory
    || (((fileperms($filesDirectory) ?: 0) & 0077) !== 0)) {
    legacy_docs_json(503, ['error' => 'legacy_document_storage_unsafe']);
}
$action = (string)($_GET['action'] ?? '');

if ($_SERVER['REQUEST_METHOD'] === 'GET' && $action === 'list') {
    $documents = [];
    foreach ($store->all() as $id => $item) {
        if (!legacy_docs_id((string)$id) || !is_array($item) || ($item['encrypted_client_side'] ?? false) === true) continue;
        try {
            $meta = legacy_docs_metadata(array_merge($item, ['id' => $id]), $filesDirectory . '/' . (string)($item['filename'] ?? ''));
            unset($meta['path']);
            $documents[] = $meta;
        } catch (Throwable) { continue; }
    }
    usort($documents, static fn(array $left, array $right): int => $right['created_at'] <=> $left['created_at']);
    legacy_docs_json(200, ['protocol' => 'SENTRYIQ-LEGACY-DOCUMENTS-V1', 'documents' => $documents]);
}

if ($_SERVER['REQUEST_METHOD'] === 'GET') {
    $id = legacy_docs_id($_GET['id'] ?? null);
    if ($id === false) legacy_docs_json(400, ['error' => 'invalid_document_id']);
    $item = $store->all()[$id] ?? null;
    if (!is_array($item) || ($item['encrypted_client_side'] ?? false) === true) legacy_docs_json(404, ['error' => 'document_not_found']);
    try { $meta = legacy_docs_metadata(array_merge($item, ['id' => $id]), $filesDirectory . '/' . (string)($item['filename'] ?? '')); }
    catch (Throwable) { legacy_docs_json(404, ['error' => 'document_not_found']); }
    $handle = @fopen($meta['path'], 'rb');
    if (!is_resource($handle)) legacy_docs_json(404, ['error' => 'document_not_found']);
    try {
        $opened = fstat($handle);
        $linked = @lstat($meta['path']);
        if (!is_array($opened) || !is_array($linked)
            || (($linked['mode'] & 0170000) !== 0100000)
            || $opened['dev'] !== $linked['dev'] || $opened['ino'] !== $linked['ino']
            || (int)$opened['size'] !== $meta['size']) legacy_docs_json(404, ['error' => 'document_not_found']);
        $metadataHeader = rtrim(strtr(base64_encode(json_encode(['name'=>$meta['name'],'mime'=>$meta['mime']], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR)), '+/', '-_'), '=');
        header('Content-Type: application/octet-stream');
        header('Content-Length: ' . $meta['size']);
        header('X-SentryIQ-Legacy-Document-Metadata: ' . $metadataHeader);
        header('Content-Disposition: attachment; filename="legacy-document.bin"');
        fpassthru($handle);
    } finally { fclose($handle); }
    exit;
}

if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    header('Allow: GET, POST');
    legacy_docs_json(405, ['error' => 'method_not_allowed']);
}
$contentLength = (int)($_SERVER['CONTENT_LENGTH'] ?? 0);
if ($contentLength <= 0 || $contentLength > 8192) legacy_docs_json(413, ['error' => 'request_too_large']);
$raw = file_get_contents('php://input', false, null, 0, 8193);
try { $request = is_string($raw) ? json_decode($raw, true, 8, JSON_THROW_ON_ERROR) : null; }
catch (Throwable) { legacy_docs_json(400, ['error' => 'invalid_json']); }
if (!is_array($request) || ($request['action'] ?? '') !== 'delete') legacy_docs_json(400, ['error' => 'invalid_request']);
$provided = trim((string)($_SERVER['HTTP_X_CSRF_TOKEN'] ?? $request['csrf_token'] ?? ''));
$expected = (string)($_SESSION['csrf_token'] ?? '');
if ($provided === '' || $expected === '' || !hash_equals($expected, $provided)) legacy_docs_json(403, ['error' => 'csrf_validation_failed']);
sentryiq_require_browser_fresh_auth();
$id = legacy_docs_id($request['id'] ?? null);
if ($id === false) legacy_docs_json(400, ['error' => 'invalid_document_id']);
$item = $store->all()[$id] ?? null;
if (!is_array($item) || ($item['encrypted_client_side'] ?? false) === true) legacy_docs_json(404, ['error' => 'document_not_found']);
try { $meta = legacy_docs_metadata(array_merge($item, ['id' => $id]), $filesDirectory . '/' . (string)($item['filename'] ?? '')); }
catch (Throwable) { legacy_docs_json(404, ['error' => 'document_not_found']); }
// Move the plaintext file out of its live name before changing the index. This
// prevents a failed index update from leaving a listed document with no file,
// and gives us a rollback path if metadata commit fails.
$quarantine = $filesDirectory . '/.legacy-delete-' . bin2hex(random_bytes(16));
if (is_link($meta['path']) || !is_file($meta['path']) || !@rename($meta['path'], $quarantine)) {
    legacy_docs_json(500, ['error' => 'document_delete_failed']);
}
try {
    $store->remove($id);
} catch (Throwable) {
    if (!is_link($quarantine) && is_file($quarantine)) @rename($quarantine, $meta['path']);
    legacy_docs_json(500, ['error' => 'document_delete_failed']);
}
if (is_link($quarantine) || !@unlink($quarantine)) {
    // The file is no longer indexed or reachable through the legacy API. Log
    // the cleanup failure for an administrator rather than restoring plaintext.
    error_log('SentryIQ legacy document quarantine cleanup failed for ID ' . $id);
    legacy_docs_json(500, ['error' => 'document_cleanup_pending']);
}
legacy_docs_json(200, ['protocol' => 'SENTRYIQ-LEGACY-DOCUMENTS-V1', 'deleted' => true, 'id' => $id]);
