<?php

declare(strict_types=1);

namespace SentryIQCloud\Documents;

final class DocumentOriginalName
{
    public static function normalize(string $name, string $extension): string
    {
        $name = basename(str_replace(chr(92), '/', $name));
        $name = preg_replace('/[\x00-\x1F\x7F]/', '', $name) ?? '';
        $name = trim($name, " .\t\n\r\0\x0B");
        if ($name === '') $name = 'Document.' . $extension;
        if (strlen($name) > 255) {
            $name = function_exists('mb_strcut') ? mb_strcut($name, 0, 255, 'UTF-8') : substr($name, 0, 255);
            $name = rtrim($name, " .\t\n\r\0\x0B");
        }
        return $name !== '' ? $name : 'Document.' . $extension;
    }
}
