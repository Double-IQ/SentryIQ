<?php

declare(strict_types=1);

require_once __DIR__ . '/../app/Vault/RecordFieldLimits.php';

use SentryIQ\Vault\RecordFieldLimits;

function recordPostLimitCheck(bool $condition, string $message): void
{
    if (!$condition) throw new RuntimeException($message);
}

recordPostLimitCheck(RecordFieldLimits::boundedString(['field'=>'abc'], 'field', 3) === 'abc', 'Valid string field should pass.');
recordPostLimitCheck(RecordFieldLimits::boundedString(['field'=>['abc']], 'field', 100) === false, 'Array field should be rejected.');
recordPostLimitCheck(RecordFieldLimits::boundedString(['field'=>'abcd'], 'field', 3) === false, 'Oversized field should be rejected.');
recordPostLimitCheck(RecordFieldLimits::boundedString([], 'field', 3) === false, 'Missing field should be rejected.');

$valid = ['Label', 'user', 'secret', 'https://example.test', 'notes', 'Personal', 'Folder'];
recordPostLimitCheck(RecordFieldLimits::withinLimits(...$valid), 'Normal record should pass limits.');
recordPostLimitCheck(RecordFieldLimits::withinLimits(str_repeat('L', 200), 'user', 'secret', '', '', 'Personal', ''), 'Maximum label should pass.');
if (function_exists('mb_strlen')) {
    recordPostLimitCheck(RecordFieldLimits::withinLimits(str_repeat('é', 200), 'user', 'secret', '', '', 'Personal', ''), 'Maximum multibyte UTF-8 label should pass by character count.');
}
recordPostLimitCheck(RecordFieldLimits::boundedString(['label'=>str_repeat('é', 200)], 'label', 800) === str_repeat('é', 200), 'UTF-8 byte cap should permit 200 two-byte label characters.');
recordPostLimitCheck(RecordFieldLimits::withinLimits('Label', str_repeat('u', 512), 'secret', '', '', str_repeat('c', 50), str_repeat('f', 100)), 'Maximum username/category/folder lengths should pass.');
recordPostLimitCheck(RecordFieldLimits::withinLimits('Label', 'user', str_repeat('p', 4096), str_repeat('u', 2048), str_repeat('n', 10000), 'Personal', ''), 'Maximum password, URL, and notes lengths should pass.');
recordPostLimitCheck(!RecordFieldLimits::withinLimits(str_repeat('L', 201), 'user', 'secret', '', '', 'Personal', ''), 'Over-limit label should fail.');
recordPostLimitCheck(!RecordFieldLimits::withinLimits('Label', str_repeat('u', 513), 'secret', '', '', 'Personal', ''), 'Over-limit username should fail.');
recordPostLimitCheck(!RecordFieldLimits::withinLimits('Label', 'user', str_repeat('p', 4097), '', '', 'Personal', ''), 'Over-limit password should fail.');
recordPostLimitCheck(!RecordFieldLimits::withinLimits('Label', 'user', 'secret', str_repeat('u', 2049), '', 'Personal', ''), 'Over-limit URL should fail.');
recordPostLimitCheck(!RecordFieldLimits::withinLimits('Label', 'user', 'secret', '', str_repeat('n', 10001), 'Personal', ''), 'Over-limit notes should fail.');
recordPostLimitCheck(!RecordFieldLimits::withinLimits('Label', 'user', 'secret', '', '', str_repeat('c', 51), ''), 'Over-limit category should fail.');
recordPostLimitCheck(!RecordFieldLimits::withinLimits('Label', 'user', 'secret', '', '', 'Personal', str_repeat('f', 101)), 'Over-limit folder should fail.');
recordPostLimitCheck(RecordFieldLimits::optionalUrlInput('') === '', 'Blank optional URL should be retained as a clear operation.');
recordPostLimitCheck(RecordFieldLimits::optionalUrlInput('https://example.test') === 'https://example.test', 'Valid-sized optional URL should pass.');
recordPostLimitCheck(RecordFieldLimits::optionalUrlInput(str_repeat('u', 2049)) === false, 'Oversized optional URL should fail.');
recordPostLimitCheck(RecordFieldLimits::validId(str_repeat('a', 32)), 'Canonical 32-char record ID should pass.');
recordPostLimitCheck(!RecordFieldLimits::validId(str_repeat('A', 32)), 'Uppercase record ID should fail.');
recordPostLimitCheck(!RecordFieldLimits::validId('../escape'), 'Path-shaped record ID should fail.');

echo "Vault record POST field validation tests passed.\n";
