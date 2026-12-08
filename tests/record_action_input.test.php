<?php

declare(strict_types=1);

require_once __DIR__ . '/../app/Vault/RecordActionInput.php';

use SentryIQ\Vault\RecordActionInput;

function recordActionInputAssert(bool $condition, string $message): void
{
    if (!$condition) throw new RuntimeException($message);
}

recordActionInputAssert(RecordActionInput::boundedString(['field'=>'abc'], 'field', 3) === 'abc', 'Valid string input should be preserved.');
recordActionInputAssert(RecordActionInput::boundedString(['field'=>['abc']], 'field', 100) === false, 'Array-valued input must be rejected.');
recordActionInputAssert(RecordActionInput::boundedString(['field'=>(object)['x'=>1]], 'field', 100) === false, 'Object-valued input must be rejected.');
recordActionInputAssert(RecordActionInput::boundedString(['field'=>'abcd'], 'field', 3) === false, 'Oversized input must be rejected.');
recordActionInputAssert(RecordActionInput::boundedString([], 'field', 3) === false, 'Missing input must be rejected.');
recordActionInputAssert(RecordActionInput::boundedString(['field'=>'x'], 'field', 0) === false, 'Invalid byte bound must be rejected.');

echo "Vault action input type and size tests passed.\n";
