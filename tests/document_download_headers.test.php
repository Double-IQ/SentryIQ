<?php

declare(strict_types=1);

require_once __DIR__ . '/../cloud/Documents/DocumentDownloadHeaders.php';

use SentryIQCloud\Documents\DocumentDownloadHeaders;

function docHeaderCheck(bool $condition,string $message):void{if(!$condition)throw new RuntimeException($message);}
$header=DocumentDownloadHeaders::contentDisposition("../private\\secret\r\nX-Evil: 1.pdf",'inline');
docHeaderCheck(str_starts_with($header,'inline; filename="'),'Disposition should be inline when explicitly allowed.');
docHeaderCheck(!str_contains($header,'/'),'Header filename must not contain path separators.');
docHeaderCheck(!str_contains($header,chr(92)),'Header filename must not contain backslashes.');
docHeaderCheck(!str_contains($header,"\r")&&!str_contains($header,"\n"),'Header must strip control characters.');
docHeaderCheck(str_contains($header,'filename*=UTF-8'),'Header should provide RFC 6266 UTF-8 filename.');
docHeaderCheck(str_starts_with(DocumentDownloadHeaders::contentDisposition('x','invalid'),'attachment;'),'Invalid disposition must fall back to attachment.');
echo "Document download header tests passed.\n";
