<?php

declare(strict_types=1);

require_once __DIR__ . '/../app/Vault/RecordFieldLimits.php';

use SentryIQ\Vault\RecordFieldLimits;

function recordFieldLimitsAssert(bool $condition, string $message): void
{
    if (!$condition) throw new RuntimeException($message);
}

$fields = ['label'=>str_repeat('L',200),'username'=>str_repeat('u',512),'password'=>str_repeat('p',4096),'url'=>str_repeat('a',2048),'notes'=>str_repeat('n',10000),'category'=>str_repeat('c',50),'folder'=>str_repeat('f',100)];
recordFieldLimitsAssert(RecordFieldLimits::valid($fields), 'Maximum accepted record fields should pass.');
foreach (['label'=>201,'username'=>513,'password'=>4097,'url'=>2049,'notes'=>10001,'category'=>51,'folder'=>101] as $field=>$length) {
    $bad = $fields;
    $bad[$field] = str_repeat('x', $length);
    recordFieldLimitsAssert(!RecordFieldLimits::valid($bad), 'Oversized field must be rejected: ' . $field);
}
$badType = $fields;
$badType['password'] = ['unexpected'];
recordFieldLimitsAssert(!RecordFieldLimits::valid($badType), 'Non-string fields must be rejected.');
recordFieldLimitsAssert(RecordFieldLimits::validId(str_repeat('a',32)), 'Canonical record ID should pass.');
recordFieldLimitsAssert(!RecordFieldLimits::validId(str_repeat('A',32)), 'Uppercase/noncanonical record ID should fail.');
recordFieldLimitsAssert(!RecordFieldLimits::validId('../invalid'), 'Path-like record ID should fail.');
echo "Vault record field limit tests passed.\n";
