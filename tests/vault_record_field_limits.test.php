<?php

declare(strict_types=1);

require_once __DIR__ . '/../app/Vault/RecordFieldLimits.php';

function fieldLimitAssert(bool $condition, string $message): void
{
    if (!$condition) throw new RuntimeException($message);
}

$valid = ['Example login', 'user@example.test', 'long-password-' . str_repeat('x', 200), 'https://example.test/login', 'private note', 'Personal', 'Work'];
fieldLimitAssert(vault_action_record_fields_within_limits(...$valid), 'Normal record fields must be accepted.');

$cases = [
    [str_repeat('L', 201), 'user', 'secret', '', '', 'Personal', ''],
    ['label', str_repeat('u', 513), 'secret', '', '', 'Personal', ''],
    ['label', 'user', str_repeat('p', 4097), '', '', 'Personal', ''],
    ['label', 'user', 'secret', str_repeat('x', 2049), '', 'Personal', ''],
    ['label', 'user', 'secret', '', str_repeat('n', 10001), 'Personal', ''],
    ['label', 'user', 'secret', '', '', str_repeat('c', 51), ''],
    ['label', 'user', 'secret', '', '', 'Personal', str_repeat('f', 101)],
    ['', 'user', 'secret', '', '', 'Personal', ''],
    ['label', 'user', '', '', '', 'Personal', ''],
];
foreach ($cases as $index => $case) {
    fieldLimitAssert(!vault_action_record_fields_within_limits(...$case), 'Oversized or missing field case ' . $index . ' must be rejected.');
}

if (function_exists('mb_strlen')) {
    $unicodeLabel = str_repeat('é', 200);
    fieldLimitAssert(vault_action_record_fields_within_limits($unicodeLabel, 'user', 'secret', '', '', 'Personal', ''), 'Unicode label limit must count characters when mbstring is present.');
}
echo "Vault record field limit tests passed.\n";
