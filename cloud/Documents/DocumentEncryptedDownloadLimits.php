<?php

declare(strict_types=1);

namespace SentryIQCloud\Documents;

final class DocumentEncryptedDownloadLimits
{
    public const MAX_ENVELOPE_BYTES = 146800640;

    public static function validSize(int|false $size): bool
    {
        return $size !== false && $size > 0 && $size <= self::MAX_ENVELOPE_BYTES;
    }
}
