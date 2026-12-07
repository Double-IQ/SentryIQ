<?php

declare(strict_types=1);

require_once __DIR__ . '/../app/Vault/RecordActionNames.php';

use SentryIQ\Vault\RecordActionNames;

function recordActionNamesAssert(bool $condition, string $message): void
{
    if (!$condition) throw new RuntimeException($message);
}

$records = [[
    'type' => 'system_config',
    'categories' => ['Personal', 'Café'],
    'folders' => ['Personal' => ['Banking', 'Email'], 'Café' => ['Factures']],
]];
recordActionNamesAssert(RecordActionNames::category($records, 'personal') === 'Personal', 'Category matching should return canonical stored casing.');
recordActionNamesAssert(RecordActionNames::category($records, 'missing') === '', 'Unknown category must be rejected.');
recordActionNamesAssert(RecordActionNames::folder($records, 'PERSONAL', 'banking') === 'Banking', 'Folder matching should return canonical stored casing.');
recordActionNamesAssert(RecordActionNames::folder($records, 'Personal', 'unknown') === '', 'Unknown folder must be rejected.');
recordActionNamesAssert(RecordActionNames::folder($records, 'Missing', 'Banking') === '', 'Folder must belong to the selected category.');
if (class_exists('Normalizer')) {
    recordActionNamesAssert(RecordActionNames::folder($records, 'Café', 'Factures') === 'Factures', 'Unicode category names should normalize consistently when intl is available.');
}
echo "Record action category and folder validation tests passed.\n";
