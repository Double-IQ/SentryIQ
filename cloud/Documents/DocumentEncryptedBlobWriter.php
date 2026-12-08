<?php

declare(strict_types=1);

namespace SentryIQCloud\Documents;

use RuntimeException;
use Throwable;

final class DocumentEncryptedBlobWriter
{
    public static function write(string $path, string $contents): void
    {
        if ($path === '' || !str_starts_with($path, '/') || $contents === '') {
            throw new RuntimeException('Encrypted document write parameters are invalid.');
        }
        $directory = dirname($path);
        $realDirectory = realpath($directory);
        if ($realDirectory === false || !is_dir($directory) || is_link($directory)
            || rtrim($realDirectory, '/') !== rtrim($directory, '/')) {
            throw new RuntimeException('Encrypted document directory is not canonical.');
        }
        if (is_link($path) || (file_exists($path) && !is_file($path))) {
            throw new RuntimeException('Encrypted document destination is not a regular file.');
        }

        $temporary = $path . '.tmp-' . bin2hex(random_bytes(12));
        $handle = @fopen($temporary, 'xb');
        if ($handle === false) throw new RuntimeException('Unable to create encrypted document temporary file.');
        $committed = false;
        try {
            if (!@chmod($temporary, 0600)) throw new RuntimeException('Unable to secure encrypted document temporary file.');
            $length = strlen($contents);
            $written = 0;
            while ($written < $length) {
                $count = fwrite($handle, substr($contents, $written));
                if (!is_int($count) || $count <= 0) throw new RuntimeException('Encrypted document write was incomplete.');
                $written += $count;
            }
            if (!fflush($handle)) throw new RuntimeException('Unable to flush encrypted document.');
            if (function_exists('fsync') && !@fsync($handle)) throw new RuntimeException('Unable to sync encrypted document.');
            $opened = fstat($handle);
            if (!is_array($opened) || $opened['size'] !== $length) throw new RuntimeException('Encrypted document temporary size is inconsistent.');
            fclose($handle);
            $handle = null;

            if (is_link($path) || file_exists($path) || !@link($temporary, $path)) throw new RuntimeException('Unable to commit encrypted document without replacing an existing file.');
            $committed = true;
            if (!@unlink($temporary)) throw new RuntimeException('Unable to remove encrypted document temporary link.');
            if (!@chmod($path, 0600)) throw new RuntimeException('Unable to secure committed encrypted document.');
            $final = @lstat($path);
            if (!is_array($final) || (($final['mode'] & 0170000) !== 0100000) || $final['size'] !== $length
                || (($final['mode'] & 0077) !== 0)) {
                throw new RuntimeException('Committed encrypted document failed integrity checks.');
            }
        } catch (Throwable $exception) {
            if (is_resource($handle)) fclose($handle);
            @unlink($temporary);
            if ($committed) @unlink($path);
            throw $exception;
        }
        if (is_resource($handle)) fclose($handle);
        @unlink($temporary);
    }
}
