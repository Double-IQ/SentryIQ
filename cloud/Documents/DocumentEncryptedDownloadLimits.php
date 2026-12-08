<?php

declare(strict_types=1);

namespace SentryIQCloud\Documents;

final class DocumentEncryptedDownloadLimits
{
    public const MAX_ENVELOPE_BYTES = 146800640; // 140 MiB, allowing base64/JSON overhead around 100 MiB plaintext.

    public static function validSize(int|false $size): bool
    {
        return is_int($size) && $size > 0 && $size <= self::MAX_ENVELOPE_BYTES;
    }
}
