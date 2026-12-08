<?php

declare(strict_types=1);

require_once __DIR__ . '/../app/Vault/RecordEditUrl.php';

function recordEditUrlAssert(bool $condition, string $message): void
{
    if (!$condition) throw new RuntimeException($message);
}

$validator = static function (string $url): string|false {
    return str_starts_with($url, 'https://') ? $url : false;
};
recordEditUrlAssert(sentryiq_record_edit_url('', $validator) === '', 'Blank edit URL should clear the saved URL.');
recordEditUrlAssert(sentryiq_record_edit_url('   ', $validator) === '', 'Whitespace-only edit URL should clear the saved URL.');
recordEditUrlAssert(sentryiq_record_edit_url('https://example.com', $validator) === 'https://example.com', 'Valid edit URL should be preserved.');
recordEditUrlAssert(sentryiq_record_edit_url('javascript:alert(1)', $validator) === false, 'Invalid edit URL should fail validation.');
echo "Vault record edit URL tests passed.\n";
