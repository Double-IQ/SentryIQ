<?php

declare(strict_types=1);

require_once __DIR__ . '/../app/Security/FirstRunInput.php';

use SentryIQ\Security\FirstRunInput;

function firstRunInputCheck(bool $condition, string $message): void
{
    if (!$condition) throw new RuntimeException($message);
}

firstRunInputCheck(FirstRunInput::boundedString(['field'=>'abc'], 'field', 3) === 'abc', 'Valid setup input should pass.');
firstRunInputCheck(FirstRunInput::boundedString(['field'=>['abc']], 'field', 100) === false, 'Array-valued setup input must be rejected.');
firstRunInputCheck(FirstRunInput::boundedString(['field'=>'abcd'], 'field', 3) === false, 'Oversized setup input must be rejected.');
firstRunInputCheck(FirstRunInput::boundedString([], 'field', 3) === false, 'Missing setup input must be rejected.');
firstRunInputCheck(FirstRunInput::boundedString(['field'=>'x'], 'field', 0) === false, 'Invalid field bound must be rejected.');

echo "First-run setup input tests passed.\n";
