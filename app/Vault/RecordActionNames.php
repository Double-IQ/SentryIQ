<?php

declare(strict_types=1);

namespace SentryIQ\Vault;

final class RecordActionNames
{
    private static function key(string $value): string
    {
        $value = trim($value);
        if (class_exists(\Normalizer::class)) {
            $normalized = \Normalizer::normalize($value, \Normalizer::FORM_C);
            if (is_string($normalized)) $value = $normalized;
        }
        return function_exists('mb_strtolower') ? mb_strtolower($value, 'UTF-8') : strtolower($value);
    }

    public static function category(array $records, string $category): string
    {
        $key = self::key($category);
        if ($key === '') return '';
        foreach ($records as $entry) {
            if (($entry['type'] ?? '') !== 'system_config' || !is_array($entry['categories'] ?? null)) continue;
            foreach ($entry['categories'] as $stored) {
                $stored = trim((string)$stored);
                if ($stored !== '' && self::key($stored) === $key) return $stored;
            }
        }
        return '';
    }

    public static function folder(array $records, string $category, string $folder): string
    {
        $categoryKey = self::key($category);
        $folderKey = self::key($folder);
        if ($categoryKey === '' || $folderKey === '') return '';
        foreach ($records as $entry) {
            if (($entry['type'] ?? '') !== 'system_config' || !is_array($entry['folders'] ?? null)) continue;
            foreach ($entry['folders'] as $storedCategory => $folders) {
                if (self::key((string)$storedCategory) !== $categoryKey || !is_array($folders)) continue;
                foreach ($folders as $storedFolder) {
                    $storedFolder = trim((string)$storedFolder);
                    if ($storedFolder !== '' && self::key($storedFolder) === $folderKey) return $storedFolder;
                }
            }
        }
        return '';
    }
}
