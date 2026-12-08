<?php

declare(strict_types=1);

require_once __DIR__ . '/../cloud/Documents/DocumentStore.php';

use SentryIQCloud\Documents\DocumentStore;

function documentStoreMetadata(string $id, string $name): array
{
    return ['original_name'=>$name,'filename'=>$id.'.txt','mime'=>'text/plain','extension'=>'txt','size'=>1,'created_at'=>time()];
}

function documentStoreCheck(bool $condition, string $message): void
{
    if (!$condition) throw new RuntimeException($message);
}

function documentStoreReject(callable $operation, string $message): void
{
    try {
        $operation();
    } catch (Throwable) {
        return;
    }
    throw new RuntimeException($message);
}

function documentStoreRemoveTree(string $path): void
{
    if (!is_dir($path) || is_link($path)) return;
    $iterator = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($path, FilesystemIterator::SKIP_DOTS),
        RecursiveIteratorIterator::CHILD_FIRST
    );
    foreach ($iterator as $item) {
        if ($item->isDir() && !$item->isLink()) rmdir($item->getPathname());
        else unlink($item->getPathname());
    }
    rmdir($path);
}

$root = sys_get_temp_dir() . '/sentryiq-document-store-' . bin2hex(random_bytes(8));
$public = $root . '/public';
$private = $root . '/private';
foreach ([$public, $private] as $directory) {
    if (!mkdir($directory, 0700, true) && !is_dir($directory)) {
        throw new RuntimeException('Unable to prepare DocumentStore test workspace.');
    }
}

try {
    $_SERVER['DOCUMENT_ROOT'] = $public;
    documentStoreReject(
        fn() => new DocumentStore($public . '/documents.json'),
        'Document metadata inside DOCUMENT_ROOT must be rejected.'
    );

    $path = $private . '/documents.json';
    $store = new DocumentStore($path);
    $idOne = str_repeat('1', 32);
    $idTwo = str_repeat('2', 32);
    $store->put($idOne, documentStoreMetadata($idOne, 'one.txt'));
    $store->put($idTwo, documentStoreMetadata($idTwo, 'two.txt'));
    documentStoreReject(fn() => $store->put(str_repeat('3', 32), ['name'=>'malformed']), 'Malformed document metadata must be rejected.');
    $mismatch = documentStoreMetadata(str_repeat('4', 32), 'wrong.txt');
    $mismatch['filename'] = str_repeat('5', 32) . '.txt';
    documentStoreReject(fn() => $store->put(str_repeat('4', 32), $mismatch), 'Metadata filename must match its document ID.');
    documentStoreCheck(count($store->all()) === 2, 'Document metadata writes should be visible.');

    $oversizedPath = $private . '/oversized-metadata.json';
    $oversizedMetadata = [];
    for ($i = 1; $i <= 10001; $i++) {
        $oversizedId = sprintf('%032x', $i);
        $oversizedMetadata[$oversizedId] = documentStoreMetadata($oversizedId, 'entry.txt');
    }
    file_put_contents($oversizedPath, json_encode($oversizedMetadata));
    chmod($oversizedPath, 0600);
    $oversizedStore = new DocumentStore($oversizedPath);
    documentStoreReject(fn() => $oversizedStore->all(), 'Metadata registries over 10,000 entries must fail closed.');

    $store->remove($idOne);
    documentStoreCheck(!isset($store->all()[$idOne]), 'Document metadata removal should be committed.');
    documentStoreReject(
        fn() => $store->remove('../invalid'),
        'Invalid document identifiers must be rejected before mutation.'
    );

    $invalidIdPath = $private . '/invalid-id.json';
    file_put_contents($invalidIdPath, json_encode(['../escape'=>documentStoreMetadata(str_repeat('6',32),'invalid.txt')]));
    chmod($invalidIdPath, 0600);
    $invalidIdStore = new DocumentStore($invalidIdPath);
    documentStoreReject(fn() => $invalidIdStore->all(), 'Malformed persisted metadata identifiers must fail closed.');

    $invalidSchemaPath = $private . '/invalid-schema.json';
    file_put_contents($invalidSchemaPath, json_encode([str_repeat('7',32)=>['original_name'=>'bad','filename'=>'bad.txt']]));
    chmod($invalidSchemaPath, 0600);
    $invalidSchemaStore = new DocumentStore($invalidSchemaPath);
    documentStoreReject(fn() => $invalidSchemaStore->all(), 'Malformed persisted metadata schema must fail closed.');

    $symlinkParent = $public . '/linked-private';
    if (!symlink($private, $symlinkParent)) throw new RuntimeException('Unable to create parent symlink fixture.');
    documentStoreReject(
        fn() => new DocumentStore($symlinkParent . '/documents.json'),
        'A symlinked parent directory must be rejected.'
    );

    $linkedFile = $private . '/linked.json';
    $outsideFile = $root . '/outside.json';
    file_put_contents($outsideFile, '{}');
    if (!symlink($outsideFile, $linkedFile)) throw new RuntimeException('Unable to create file symlink fixture.');
    documentStoreReject(
        fn() => new DocumentStore($linkedFile),
        'A symlinked metadata file must be rejected.'
    );

    $lockPath = $private . '/locked.json';
    $lockStore = new DocumentStore($lockPath);
    file_put_contents($private . '/target.json', '{}');
    if (!symlink($private . '/target.json', $lockPath . '.lock')) throw new RuntimeException('Unable to create lock symlink fixture.');
    documentStoreReject(
        fn() => $lockStore->all(),
        'A symlinked metadata lock must be rejected.'
    );
    unlink($lockPath . '.lock');

    $permissionsPath = $private . '/bad-permissions.json';
    file_put_contents($permissionsPath, '{}');
    chmod($permissionsPath, 0644);
    $permissionsStore = new DocumentStore($permissionsPath);
    documentStoreReject(
        fn() => $permissionsStore->all(),
        'Metadata files readable by group/other must be rejected.'
    );

    // Concurrent independent writers must not lose each other's updates.
    $concurrentPath = $private . '/concurrent.json';
    $childCode = 'require ' . var_export(dirname(__DIR__) . '/cloud/Documents/DocumentStore.php', true) . ';'
        . '$s=new \\SentryIQCloud\\Documents\\DocumentStore($argv[1]);'
        . 'for($i=0;$i<20;$i++){ $id=sprintf("%032x", ((int)$argv[2])*100+$i+1); $s->put($id,["original_name"=>"worker.txt","filename"=>$id.".txt","mime"=>"text/plain","extension"=>"txt","size"=>1,"created_at"=>time()]); }';
    $processes = [];
    foreach ([1, 2] as $worker) {
        $pipes = [];
        $process = proc_open([PHP_BINARY, '-r', $childCode, $concurrentPath, (string)$worker], [
            0 => ['pipe', 'r'],
            1 => ['pipe', 'w'],
            2 => ['pipe', 'w'],
        ], $pipes);
        if (!is_resource($process)) throw new RuntimeException('Unable to start concurrent DocumentStore writer.');
        fclose($pipes[0]);
        $processes[] = [$process, $pipes];
    }
    foreach ($processes as [$process, $pipes]) {
        $stdout = stream_get_contents($pipes[1]);
        $stderr = stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        $exit = proc_close($process);
        documentStoreCheck($exit === 0, 'Concurrent writer failed: ' . $stderr . $stdout);
    }
    $concurrent = (new DocumentStore($concurrentPath))->all();
    documentStoreCheck(count($concurrent) === 40, 'Concurrent metadata updates were lost.');

    echo "Document metadata locking and path tests passed.\\n";
} finally {
    unset($_SERVER['DOCUMENT_ROOT']);
    documentStoreRemoveTree($root);
}
