<?php

declare(strict_types=1);

require_once __DIR__ . '/../cloud/Documents/DocumentStoragePaths.php';

use SentryIQCloud\Documents\DocumentStoragePaths;

function docPathCheck(bool $condition, string $message): void { if (!$condition) throw new RuntimeException($message); }
function docPathReject(callable $fn, string $message): void { try { $fn(); } catch (Throwable) { return; } throw new RuntimeException($message); }

$root=sys_get_temp_dir().'/sentryiq-doc-paths-'.bin2hex(random_bytes(8));
$public=$root.'/public';$private=$root.'/private';
mkdir($public,0700,true);mkdir($private,0700,true);
try {
    $_SERVER['DOCUMENT_ROOT']=$public;
    $files=DocumentStoragePaths::filesDirectory($private,true);
    docPathCheck(realpath($files)===$files,'Private files directory must be canonical.');
    docPathCheck(((int)fileperms($files)&0077)===0,'Private files directory must be owner-only.');
    docPathCheck(((int)fileperms($private.'/documents')&0077)===0,'Intermediate documents directory must be owner-only.');
    docPathCheck(DocumentStoragePaths::resolveFile($files,str_repeat('a',32).'.pdf')===$files.'/'.str_repeat('a',32).'.pdf','Canonical document filename should resolve.');
    docPathReject(fn()=>DocumentStoragePaths::filesDirectory($public,true),'Public web-root storage must be rejected.');
    docPathReject(fn()=>DocumentStoragePaths::resolveFile($files,'../escape'),'Path-shaped filename must be rejected.');
    $target=$root.'/target';mkdir($target,0700);
    $linked=$root.'/linked';if(symlink($target,$linked))docPathReject(fn()=>DocumentStoragePaths::filesDirectory($linked,true),'Symlinked private data directory must be rejected.');
    $blob=$files.'/'.str_repeat('b',32).'.txt';file_put_contents($blob,'x');$outside=$root.'/outside';file_put_contents($outside,'x');
    if(symlink($outside,$blob))docPathReject(fn()=>DocumentStoragePaths::resolveFile($files,str_repeat('b',32).'.txt'),'Symlinked document blob must be rejected.');
} finally {
    unset($_SERVER['DOCUMENT_ROOT']);
    $it=new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root,FilesystemIterator::SKIP_DOTS),RecursiveIteratorIterator::CHILD_FIRST);
    foreach($it as $item){if($item->isDir()&&!$item->isLink())rmdir($item->getPathname());else unlink($item->getPathname());}
    rmdir($root);
}
echo "Document storage path tests passed.\n";
