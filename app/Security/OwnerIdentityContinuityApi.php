<?php

declare(strict_types=1);

namespace SentryIQ\Security;

use RuntimeException;

/**
 * Authenticated owner identity-continuity service facade.
 *
 * The host must resolve ownerId from the authenticated session. Activation is
 * accepted only when the provisioned verifier validates the proof and returns
 * the exact keyset descriptor. Every response is signed over its exact payload
 * bytes by the independently pinned continuity response signer.
 */
final class OwnerIdentityContinuityApi
{
    private const DOMAIN = "SENTRYIQ-OWNER-IDENTITY-CONTINUITY-RESPONSE-V1\n";
    private const RESPONSE_TTL = 60;

    /**
     * @param callable(string,string):array{kid:string,signature:string} $signResponse
     * @param callable(string,array<string,mixed>,array<string,mixed>,int):array $verifyActivation
     */
    public function __construct(
        private readonly OwnerIdentityContinuityStore $store,
        private readonly string $ownerId,
        private readonly mixed $signResponse,
        private readonly mixed $verifyActivation
    ) {
        if (!preg_match('/^[A-Za-z0-9._:-]{1,256}$/D', $ownerId)
            || !is_callable($signResponse) || !is_callable($verifyActivation)) {
            throw new RuntimeException('Owner continuity signing and activation verification must be provisioned.');
        }
    }

    public function status(int $now): array
    {
        return $this->envelope($this->publicRecord($this->store->status($this->ownerId), $now), $now);
    }

    public function reserve(int $now): array
    {
        return $this->envelope($this->publicRecord($this->store->reserve($this->ownerId, $now), $now), $now);
    }

    /** @param array<string,mixed> $proof */
    public function activate(string $reservationId, array $proof, int $now): array
    {
        $record = $this->store->status($this->ownerId);
        if (!in_array(($record['state'] ?? null), ['SETUP_RESERVED', 'ACTIVE'], true)
            || !hash_equals((string)($record['reservation']['id'] ?? ''), $reservationId)) {
            throw new RuntimeException('No matching pending owner identity reservation.');
        }
        $activation = ($this->verifyActivation)($this->ownerId, $record['reservation'], $proof, $now);
        if (!is_array($activation)) {
            throw new RuntimeException('Owner identity activation proof was rejected.');
        }
        if (($record['state'] ?? null) === 'ACTIVE') {
            // Proof verification may mint a fresh receipt ID on every invocation.
            // An exact proof replay must preserve the already committed receipt.
            $existing = $record['activation'] ?? null;
            foreach (['signing_spki_sha256', 'agreement_spki_sha256', 'keyset_sha256', 'assurance'] as $field) {
                if (!is_array($existing) || !is_string($activation[$field] ?? null)
                    || !hash_equals((string)($existing[$field] ?? ''), $activation[$field])) {
                    throw new RuntimeException('Conflicting activation replay rejected.');
                }
            }
            return $this->envelope($this->publicRecord($record, $now), $now);
        }
        $active = $this->store->activate($this->ownerId, $reservationId, $activation, $now);
        return $this->envelope($this->publicRecord($active, $now), $now);
    }

    private function publicRecord(array $record, int $now): array
    {
        $payload = [
            'protocol' => 'SENTRYIQ-OWNER-IDENTITY-CONTINUITY-V1',
            'owner_id' => $this->ownerId,
            'state' => $record['state'],
            'sequence' => $record['sequence'],
            'issued_at' => $now,
            'expires_at' => $now + self::RESPONSE_TTL,
        ];
        if (isset($record['reservation'])) $payload['reservation'] = $record['reservation'];
        if (isset($record['activation'])) $payload['activation'] = $record['activation'];
        return $payload;
    }

    private function envelope(array $payload, int $now): array
    {
        if ($now <= 0) throw new RuntimeException('Continuity response timestamp is invalid.');
        $bytes = json_encode($payload, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES);
        $transcript = self::DOMAIN . pack('N', strlen($bytes)) . $bytes;
        $signed = ($this->signResponse)($this->ownerId, $transcript);
        if (!is_array($signed)
            || !is_string($signed['kid'] ?? null)
            || !preg_match('/^[A-Za-z0-9._-]{1,128}$/D', $signed['kid'])
            || !is_string($signed['signature'] ?? null)
            || !preg_match('/^[A-Za-z0-9_-]{86}$/D', $signed['signature'])) {
            throw new RuntimeException('Continuity response signer returned an invalid signature descriptor.');
        }
        return [
            'protocol' => 'SENTRYIQ-OWNER-IDENTITY-CONTINUITY-ENVELOPE-V1',
            'payload_base64url' => self::base64Url($bytes),
            'signer_kid' => $signed['kid'],
            'signature' => $signed['signature'],
        ];
    }

    private static function base64Url(string $bytes): string
    {
        return rtrim(strtr(base64_encode($bytes), '+/', '-_'), '=');
    }
}
