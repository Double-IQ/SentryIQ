<?php

declare(strict_types=1);

require_once dirname(__DIR__, 2) . '/security_bootstrap.php';
sentryiq_security_bootstrap();
sentryiq_require_auth();
require_once dirname(__DIR__, 2) . '/cloud/Documents/DocumentStore.php';
require_once dirname(__DIR__, 2) . '/cloud/Documents/DocumentStoragePaths.php';
require_once dirname(__DIR__, 2) . '/cloud/Documents/DocumentDownloadIntegrity.php';
require_once dirname(__DIR__, 2) . '/cloud/Documents/DocumentEncryptedDownloadLimits.php';
require_once dirname(__DIR__, 2) . '/cloud/Documents/DocumentDownloadHeaders.php';
use SentryIQCloud\Documents\DocumentStore;

$configFile = dirname(__DIR__, 2) . '/sentryiq_config.php';
$config = is_file($configFile) ? require $configFile : null;
if (!is_array($config)) { http_response_code(503); exit('SentryIQ configuration is unavailable.'); }
$dataDir = rtrim((string)($config['data_dir'] ?? ''), '/');
if ($dataDir === '' || !str_starts_with($dataDir, '/') || !is_dir($dataDir) || is_link($dataDir)) { http_response_code(503); exit('SentryIQ secure runtime is unavailable.'); }
$engine = $dataDir . '/vault_engine.php';
if (!is_file($engine) || is_link($engine)) { http_response_code(503); exit('SentryIQ secure runtime is unavailable.'); }
require_once $engine;
$masterKey = $_SESSION['master_key'] ?? null;
if (!is_string($masterKey) || strlen($masterKey) !== 32) { http_response_code(403); exit('Authentication required.'); }

$idInput = $_GET['id'] ?? null;
$id = is_string($idInput) && strlen($idInput) <= 32 ? $idInput : '';
if (!preg_match('/^[a-f0-9]{32}$/', $id)) { http_response_code(404); exit('Document not found.'); }
$store = new DocumentStore($dataDir . '/documents/metadata.json');
$metadata = $store->all()[$id] ?? null;
if (!is_array($metadata)) { http_response_code(404); exit('Document not found.'); }
$filename = (string)($metadata['filename'] ?? '');
if (!\SentryIQCloud\Documents\DocumentDownloadIntegrity::validExpectedSize($metadata['size'] ?? null)) { http_response_code(404); exit('Document not found.'); }
try {
    $filesDir = \SentryIQCloud\Documents\DocumentStoragePaths::filesDirectory($dataDir, false);
    $path = \SentryIQCloud\Documents\DocumentStoragePaths::resolveFile($filesDir, $filename);
} catch (Throwable) { http_response_code(404); exit('Document not found.'); }
if (!is_file($path)) { http_response_code(404); exit('Document not found.'); }

$mime = (string)($metadata['mime'] ?? 'application/octet-stream');
$downloadName = (string)($metadata['original_name'] ?? 'Document');
$downloadName = preg_replace('/[\x00-\x1F\x7F]+/', '', $downloadName) ?: 'Document';
$disposition = in_array($mime, ['application/pdf', 'text/plain', 'text/csv'], true) ? 'inline' : 'attachment';

$encryptedSize = @filesize($path);
if (!\SentryIQCloud\Documents\DocumentEncryptedDownloadLimits::validSize($encryptedSize)) { http_response_code(404); exit('Document not found.'); }
$encrypted = @file_get_contents($path);
if (!is_string($encrypted) || $encrypted === '' || strlen($encrypted) !== $encryptedSize) { http_response_code(404); exit('Document not found.'); }
$contents = \vault_decrypt_blob_with_key($encrypted, 'document:' . $id, $masterKey);
if (!is_string($contents) || !\SentryIQCloud\Documents\DocumentDownloadIntegrity::matchesExpectedSize((int)$metadata['size'], $contents)) {
    http_response_code(404);
    exit('Document could not be decrypted.');
}

header('Content-Type: ' . $mime);
header('Content-Length: ' . (string)strlen($contents));
header('Content-Disposition: ' . \SentryIQCloud\Documents\DocumentDownloadHeaders::contentDisposition($downloadName, $disposition));
header('Cache-Control: private, no-store');
header('X-Content-Type-Options: nosniff');
echo $contents;
exit;
