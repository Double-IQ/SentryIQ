<?php

declare(strict_types=1);

require_once __DIR__ . '/../app/Vault/RecordActionFieldLimits.php';

use SentryIQ\Vault\RecordActionFieldLimits;

function recordActionFieldLimitsAssert(bool $condition, string $message): void
{
    if (!$condition) throw new RuntimeException($message);
}

recordActionFieldLimitsAssert(RecordActionFieldLimits::validEntryId(str_repeat('a', 32)), 'Canonical 32-character hex record ID should pass.');
recordActionFieldLimitsAssert(!RecordActionFieldLimits::validEntryId('sys_config_node'), 'System configuration IDs must not be accepted for record actions.');
recordActionFieldLimitsAssert(!RecordActionFieldLimits::validEntryId(str_repeat('a', 31)), 'Short record IDs must fail.');

$values = [str_repeat('L', 200), str_repeat('u', 512), str_repeat('p', 4096), str_repeat('x', 2048), str_repeat('n', 10000), str_repeat('c', 50), str_repeat('f', 100)];
recordActionFieldLimitsAssert(RecordActionFieldLimits::valid(...$values), 'Maximum accepted lengths should pass.');
$values[0] .= 'L';
recordActionFieldLimitsAssert(!RecordActionFieldLimits::valid(...$values), 'Label over limit must fail.');
$values[0] = str_repeat('L', 200);
$values[2] .= 'p';
recordActionFieldLimitsAssert(!RecordActionFieldLimits::valid(...$values), 'Password over byte limit must fail.');
$values[2] = str_repeat('p', 4096);
$values[4] .= 'n';
recordActionFieldLimitsAssert(!RecordActionFieldLimits::valid(...$values), 'Notes over limit must fail.');
echo "Record action field limit tests passed.\\n";
