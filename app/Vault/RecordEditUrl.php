<?php

declare(strict_types=1);

function sentryiq_record_edit_url(string $rawUrl, callable $validateUrl): string|false
{
    $rawUrl = trim($rawUrl);
    return $rawUrl === '' ? '' : $validateUrl($rawUrl);
}
