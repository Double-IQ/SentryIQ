<?php

declare(strict_types=1);

require_once __DIR__ . '/../cloud/Documents/DocumentFileDeletion.php';

use SentryIQCloud\Documents\DocumentFileDeletion;

function docDeleteCheck(bool $condition,string $message):void{if(!$condition)throw new RuntimeException($message);}
$root=sys_get_temp_dir().'/sentryiq-doc-delete-'.bin2hex(random_bytes(8));mkdir($root,0700,true);
try{
    $file=$root.'/blob';file_put_contents($file,'cipher');
    docDeleteCheck(DocumentFileDeletion::delete($file),'Regular blob should delete.');
    docDeleteCheck(!file_exists($file),'Blob should be gone after delete.');
    docDeleteCheck(DocumentFileDeletion::delete($file),'Missing blob deletion should be idempotent.');
    $target=$root.'/target';file_put_contents($target,'cipher');$link=$root.'/link';
    if(symlink($target,$link)){docDeleteCheck(!DocumentFileDeletion::delete($link),'Symlink deletion must fail closed.');docDeleteCheck(file_exists($target),'Symlink target must be preserved.');}
}finally{
    foreach(['link','target','blob'] as $name){$path=$root.'/'.$name;if(is_link($path)||is_file($path))unlink($path);}rmdir($root);
}
echo "Document file deletion tests passed.\n";
