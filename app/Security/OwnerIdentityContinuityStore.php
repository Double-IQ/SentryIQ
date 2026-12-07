<?php

declare(strict_types=1);

namespace SentryIQ\Security;

use RuntimeException;

/**
 * Durable, monotonic owner master-identity lifecycle registry.
 *
 * Owner records must be explicitly provisioned by trusted server-side
 * administration. A missing owner record is UNKNOWN, never first-use.
 * The caller must verify the activation proof and platform evidence before
 * invoking activate(); this store enforces the durable state transition.
 */
final class OwnerIdentityContinuityStore
{
    private const VERSION = 1;
    private const MAX_OWNERS = 10000;
    private const MAX_BYTES = 8_388_608;

    public function __construct(private readonly string $directory)
    {
        $real = realpath($directory);
        if ($real === false || !is_dir($real) || is_link($directory)
            || (((fileperms($real) ?: 0) & 0077) !== 0)
            || !self::outsideDocumentRoot($real)) {
            throw new RuntimeException('Identity continuity storage must be private and outside the document root.');
        }
    }

    /** Explicit administrative provisioning; never called by a client request. */
    public function provisionOwner(string $ownerId, int $now): array
    {
        self::assertOwner($ownerId);
        if ($now <= 0) throw new RuntimeException('Provisioning timestamp is invalid.');
        return $this->mutate(function (array &$state) use ($ownerId, $now): array {
            if (isset($state['owners'][$ownerId])) {
                throw new RuntimeException('Owner continuity record already exists.');
            }
            if (count($state['owners']) >= self::MAX_OWNERS) {
                throw new RuntimeException('Owner continuity registry capacity reached.');
            }
            $record = [
                'owner_id' => $ownerId,
                'state' => 'UNINITIALIZED',
                'sequence' => 1,
                'provisioned_at' => $now,
                'updated_at' => $now,
            ];
            $state['owners'][$ownerId] = $record;
            return $record;
        });
    }

    /** Missing owner records fail closed rather than being interpreted as new owners. */
    public function status(string $ownerId): array
    {
        self::assertOwner($ownerId);
        return $this->read(function (array $state) use ($ownerId): array {
            $record = $state['owners'][$ownerId] ?? null;
            if (!is_array($record)) throw new RuntimeException('Owner continuity is UNKNOWN: no provisioned record exists.');
            return $record;
        });
    }

    /**
     * Atomically reserve the one allowed first-identity ceremony.
     * A reservation never expires back to UNINITIALIZED.
     */
    public function reserve(string $ownerId, int $now): array
    {
        self::assertOwner($ownerId);
        if ($now <= 0) throw new RuntimeException('Reservation timestamp is invalid.');
        return $this->mutate(function (array &$state) use ($ownerId, $now): array {
            $record = $state['owners'][$ownerId] ?? null;
            if (!is_array($record)) throw new RuntimeException('Owner continuity is UNKNOWN: no provisioned record exists.');
            // A lost HTTP response must not strand the owner. Replaying reserve
            // returns the exact durable ceremony; it never mints a second challenge.
            if (($record['state'] ?? null) === 'SETUP_RESERVED') {
                if ($now < (int)($record['reservation']['reserved_at'] ?? PHP_INT_MAX)) {
                    throw new RuntimeException('Reservation retry timestamp precedes the durable reservation.');
                }
                return $record;
            }
            if (($record['state'] ?? null) !== 'UNINITIALIZED') {
                throw new RuntimeException('Owner is not eligible for a first-identity reservation.');
            }
            if ($now < (int)($record['updated_at'] ?? 0)) {
                throw new RuntimeException('Reservation timestamp cannot precede the owner lifecycle state.');
            }
            $reservation = [
                'id' => bin2hex(random_bytes(16)),
                'challenge' => self::base64Url(random_bytes(32)),
                'reserved_at' => $now,
            ];
            $record['state'] = 'SETUP_RESERVED';
            $record['reservation'] = $reservation;
            $record['sequence']++;
            $record['updated_at'] = $now;
            $state['owners'][$ownerId] = $record;
            return $record;
        });
    }

    /**
     * Commit ACTIVE only after the caller has verified key possession,
     * keyset binding, and platform assurance evidence.
     *
     * @param array{signing_spki_sha256:string,agreement_spki_sha256:string,keyset_sha256:string,assurance:string,receipt_id:string} $activation
     */
    public function activate(string $ownerId, string $reservationId, array $activation, int $now): array
    {
        self::assertOwner($ownerId);
        if ($now <= 0 || !preg_match('/^[a-f0-9]{32}$/D', $reservationId)) {
            throw new RuntimeException('Activation binding is malformed.');
        }
        foreach (['signing_spki_sha256', 'agreement_spki_sha256', 'keyset_sha256'] as $field) {
            if (!is_string($activation[$field] ?? null) || !preg_match('/^[a-f0-9]{64}$/D', $activation[$field])) {
                throw new RuntimeException('Activation key fingerprint or keyset digest is malformed.');
            }
        }
        if (!is_string($activation['assurance'] ?? null)
            || !in_array($activation['assurance'], ['android-strongbox', 'android-tee-qualified', 'strongbox', 'tee', 'secure-enclave', 'software', 'owner-approved'], true)
            || !is_string($activation['receipt_id'] ?? null)
            || !preg_match('/^[a-f0-9]{32}$/D', $activation['receipt_id'])) {
            throw new RuntimeException('Activation assurance or receipt identifier is invalid.');
        }

        return $this->mutate(function (array &$state) use ($ownerId, $reservationId, $activation, $now): array {
            $record = $state['owners'][$ownerId] ?? null;
            if (!is_array($record)) throw new RuntimeException('Owner has no provisioned continuity record.');
            $reservation = $record['reservation'] ?? null;
            if (!is_array($reservation) || !hash_equals((string)($reservation['id'] ?? ''), $reservationId)) {
                throw new RuntimeException('Identity reservation binding mismatch.');
            }
            if ($now < (int)($reservation['reserved_at'] ?? 0)) {
                throw new RuntimeException('Activation timestamp cannot precede the identity reservation.');
            }
            $activationRecord = [
                'signing_spki_sha256' => $activation['signing_spki_sha256'],
                'agreement_spki_sha256' => $activation['agreement_spki_sha256'],
                'keyset_sha256' => $activation['keyset_sha256'],
                'assurance' => $activation['assurance'],
                'receipt_id' => $activation['receipt_id'],
                'activated_at' => $now,
            ];
            if (($record['state'] ?? null) === 'ACTIVE') {
                $existing = $record['activation'] ?? null;
                // Proof verification is intentionally repeated before reaching this
                // branch, and each verification may mint a fresh candidate receipt ID.
                // Idempotency is therefore defined by the immutable keyset binding,
                // not by the newly generated receipt identifier or retry timestamp.
                foreach (['signing_spki_sha256', 'agreement_spki_sha256', 'keyset_sha256', 'assurance'] as $field) {
                    if (!is_array($existing) || !hash_equals((string)($existing[$field] ?? ''), (string)$activationRecord[$field])) {
                        throw new RuntimeException('Conflicting activation replay rejected.');
                    }
                }
                return $record;
            }
            if (($record['state'] ?? null) !== 'SETUP_RESERVED') {
                throw new RuntimeException('Owner has no pending identity reservation.');
            }
            $record['state'] = 'ACTIVE';
            $record['activation'] = $activationRecord;
            $record['sequence']++;
            $record['updated_at'] = $now;
            $state['owners'][$ownerId] = $record;
            return $record;
        });
    }

    /** Ambiguous/interrupted setup is explicitly terminal pending recovery, never reset to virgin. */
    public function requireRecovery(string $ownerId, string $reservationId, int $now): array
    {
        self::assertOwner($ownerId);
        if ($now <= 0 || !preg_match('/^[a-f0-9]{32}$/D', $reservationId)) {
            throw new RuntimeException('Recovery transition binding is malformed.');
        }
        return $this->mutate(function (array &$state) use ($ownerId, $reservationId, $now): array {
            $record = $state['owners'][$ownerId] ?? null;
            if (!is_array($record) || ($record['state'] ?? null) !== 'SETUP_RESERVED'
                || !hash_equals((string)($record['reservation']['id'] ?? ''), $reservationId)) {
                throw new RuntimeException('Recovery transition does not match the pending reservation.');
            }
            if ($now < (int)($record['reservation']['reserved_at'] ?? 0)) {
                throw new RuntimeException('Recovery timestamp cannot precede the identity reservation.');
            }
            $record['state'] = 'RECOVERY_REQUIRED';
            $record['sequence']++;
            $record['updated_at'] = $now;
            $state['owners'][$ownerId] = $record;
            return $record;
        });
    }

    private function read(callable $operation): mixed
    {
        return $this->withLock(LOCK_SH, function () use ($operation): mixed {
            return $operation($this->load());
        });
    }

    private function mutate(callable $operation): mixed
    {
        return $this->withLock(LOCK_EX, function () use ($operation): mixed {
            $state = $this->load();
            $result = $operation($state);
            $this->persist($state);
            return $result;
        });
    }

    private function withLock(int $mode, callable $operation): mixed
    {
        $lockPath = $this->directory . '/.owner-identity-continuity.lock';
        if (is_link($lockPath)) throw new RuntimeException('Continuity lock must not be a symbolic link.');
        $lock = @fopen($lockPath, 'c+b');
        if (!is_resource($lock)) throw new RuntimeException('Unable to open continuity lock.');
        try {
            if (!flock($lock, $mode)) throw new RuntimeException('Unable to lock continuity registry.');
            @chmod($lockPath, 0600);
            clearstatcache(true, $lockPath);
            if (((fileperms($lockPath) ?: 0) & 0777) !== 0600) {
                throw new RuntimeException('Continuity lock permissions are not private.');
            }
            return $operation();
        } finally {
            flock($lock, LOCK_UN);
            fclose($lock);
        }
    }

    private function load(): array
    {
        $path = $this->directory . '/.owner-identity-continuity.json';
        if (is_link($path) || (file_exists($path) && !is_file($path))) {
            throw new RuntimeException('Continuity registry path is unsafe.');
        }
        if (!is_file($path)) return ['version' => self::VERSION, 'owners' => []];
        clearstatcache(true, $path);
        if (((fileperms($path) ?: 0) & 0777) !== 0600) {
            throw new RuntimeException('Continuity registry permissions are not private.');
        }
        if ((filesize($path) ?: 0) > self::MAX_BYTES) throw new RuntimeException('Continuity registry exceeds its size limit.');
        $raw = @file_get_contents($path);
        try {
            $state = is_string($raw) ? json_decode($raw, true, 32, JSON_THROW_ON_ERROR) : null;
        } catch (\JsonException $error) {
            throw new RuntimeException('Continuity registry is corrupt; refusing to reset it.', 0, $error);
        }
        if (!is_array($state) || ($state['version'] ?? null) !== self::VERSION
            || !is_array($state['owners'] ?? null) || count($state['owners']) > self::MAX_OWNERS) {
            throw new RuntimeException('Continuity registry schema is invalid; refusing to reset it.');
        }
        foreach ($state['owners'] as $ownerId => $record) {
            if (!is_string($ownerId) || !preg_match('/^[A-Za-z0-9._:-]{1,256}$/D', $ownerId)
                || !is_array($record) || ($record['owner_id'] ?? null) !== $ownerId
                || !is_string($record['state'] ?? null) || !is_int($record['sequence'] ?? null)
                || !is_int($record['provisioned_at'] ?? null) || $record['provisioned_at'] <= 0
                || !is_int($record['updated_at'] ?? null) || $record['updated_at'] < $record['provisioned_at']) {
                throw new RuntimeException('Continuity registry owner record is malformed.');
            }
            $expectedSequence = match ($record['state']) {
                'UNINITIALIZED' => 1,
                'SETUP_RESERVED' => 2,
                'ACTIVE', 'RECOVERY_REQUIRED' => 3,
                default => 0,
            };
            if ($expectedSequence === 0 || $record['sequence'] !== $expectedSequence) {
                throw new RuntimeException('Continuity registry state sequence is invalid.');
            }
            if ($record['state'] === 'UNINITIALIZED'
                && (array_key_exists('reservation', $record) || array_key_exists('activation', $record))) {
                throw new RuntimeException('Uninitialized owner record must not contain prior setup material.');
            }
            if ($record['state'] !== 'UNINITIALIZED') {
                $reservation = $record['reservation'] ?? null;
                if (!is_array($reservation)
                    || !is_string($reservation['id'] ?? null) || !preg_match('/^[a-f0-9]{32}$/D', $reservation['id'])
                    || !is_string($reservation['challenge'] ?? null) || !preg_match('/^[A-Za-z0-9_-]{43}$/D', $reservation['challenge'])
                    || !is_int($reservation['reserved_at'] ?? null)
                    || $reservation['reserved_at'] < $record['provisioned_at']
                    || $reservation['reserved_at'] > $record['updated_at']) {
                    throw new RuntimeException('Continuity registry reservation record is malformed.');
                }
            }
            if ($record['state'] !== 'ACTIVE' && array_key_exists('activation', $record)) {
                throw new RuntimeException('Non-active owner record must not contain activation material.');
            }
            if ($record['state'] === 'ACTIVE') {
                $activation = $record['activation'] ?? null;
                if (!is_array($activation)
                    || !is_string($activation['signing_spki_sha256'] ?? null) || !preg_match('/^[a-f0-9]{64}$/D', $activation['signing_spki_sha256'])
                    || !is_string($activation['agreement_spki_sha256'] ?? null) || !preg_match('/^[a-f0-9]{64}$/D', $activation['agreement_spki_sha256'])
                    || !is_string($activation['keyset_sha256'] ?? null) || !preg_match('/^[a-f0-9]{64}$/D', $activation['keyset_sha256'])
                    || !is_string($activation['assurance'] ?? null)
                    || !in_array($activation['assurance'], ['android-strongbox', 'android-tee-qualified', 'strongbox', 'tee', 'secure-enclave', 'software', 'owner-approved'], true)
                    || !is_string($activation['receipt_id'] ?? null) || !preg_match('/^[a-f0-9]{32}$/D', $activation['receipt_id'])
                    || !is_int($activation['activated_at'] ?? null)
                    || $activation['activated_at'] < ($record['reservation']['reserved_at'] ?? $record['provisioned_at'])
                    || $activation['activated_at'] > $record['updated_at']) {
                    throw new RuntimeException('Continuity registry activation record is malformed.');
                }
            }
        }
        return $state;
    }

    private function persist(array $state): void
    {
        $path = $this->directory . '/.owner-identity-continuity.json';
        if (is_link($path)) throw new RuntimeException('Continuity registry must not be a symbolic link.');
        $json = json_encode($state, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
        if (strlen($json) > self::MAX_BYTES) throw new RuntimeException('Continuity registry exceeds its size limit.');
        $temp = $this->directory . '/.owner-identity-continuity-' . bin2hex(random_bytes(8)) . '.tmp';
        $handle = @fopen($temp, 'x+b');
        if (!is_resource($handle)) throw new RuntimeException('Unable to create continuity registry update.');
        try {
            if (!@chmod($temp, 0600) || (((fileperms($temp) ?: 0) & 0777) !== 0600)) {
                throw new RuntimeException('Unable to protect continuity registry update.');
            }
            if (fwrite($handle, $json) !== strlen($json) || !fflush($handle)
                || (function_exists('fsync') && !fsync($handle))) {
                throw new RuntimeException('Unable to durably write continuity registry.');
            }
        } catch (\Throwable $error) {
            fclose($handle);
            @unlink($temp);
            throw $error;
        }
        fclose($handle);
        if (!@rename($temp, $path)) {
            @unlink($temp);
            throw new RuntimeException('Unable to atomically commit continuity registry.');
        }
        @chmod($path, 0600);
        clearstatcache(true, $path);
        if (((fileperms($path) ?: 0) & 0777) !== 0600) {
            throw new RuntimeException('Committed continuity registry permissions are not private.');
        }
    }

    private static function outsideDocumentRoot(string $directory): bool
    {
        $documentRoot = trim((string)($_SERVER['DOCUMENT_ROOT'] ?? ''));
        if ($documentRoot === '') return PHP_SAPI === 'cli';
        $root = realpath($documentRoot);
        if ($root === false || !is_dir($root)) return false;
        $root = rtrim($root, DIRECTORY_SEPARATOR);
        $target = rtrim($directory, DIRECTORY_SEPARATOR);
        if ($root === '') $root = DIRECTORY_SEPARATOR;
        if (DIRECTORY_SEPARATOR === '\\') {
            $root = strtolower($root);
            $target = strtolower($target);
        }
        return $target !== $root && !str_starts_with($target, rtrim($root, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR);
    }

    private static function assertOwner(string $ownerId): void
    {
        if (!preg_match('/^[A-Za-z0-9._:-]{1,256}$/D', $ownerId)) {
            throw new RuntimeException('Owner identifier is invalid.');
        }
    }

    private static function base64Url(string $value): string
    {
        return rtrim(strtr(base64_encode($value), '+/', '-_'), '=');
    }
}
