<?php

declare(strict_types=1);

namespace SentryIQ\Security;

use RuntimeException;

/**
 * Verifies first-use key possession and delegates platform attestation policy.
 *
 * The platform callback must validate the complete Android attestation chain
 * (including the reservation challenge and app/device policy), or the approved
 * iOS App Attest evidence. App Attest is not treated as direct Secure Enclave
 * key attestation. The client never chooses its own accepted assurance level.
 */
final class OwnerIdentityActivationProofVerifier
{
    private const DOMAIN = "SENTRYIQ-OWNER-IDENTITY-RESERVATION-PROOF-V1\n";

    /** @param callable(string,array<string,mixed>,array<string,mixed>,array<string,mixed>):string $verifyPlatformEvidence */
    public function __construct(private readonly mixed $verifyPlatformEvidence)
    {
        if (!is_callable($verifyPlatformEvidence)) {
            throw new RuntimeException('A platform attestation policy verifier must be provisioned.');
        }
    }

    /** @return array{signing_spki_sha256:string,agreement_spki_sha256:string,keyset_sha256:string,assurance:string,receipt_id:string} */
    public function __invoke(string $ownerId, array $reservation, array $proof, int $now): array
    {
        if ($now <= 0 || !is_string($reservation['challenge'] ?? null)) {
            throw new RuntimeException('Identity reservation proof is not bound to a valid challenge.');
        }
        $challenge = self::decodeBase64Url($reservation['challenge']);
        if (strlen($challenge) !== 32) throw new RuntimeException('Identity reservation challenge has an invalid length.');

        $signingPem = $proof['signing_public_key_pem'] ?? null;
        $agreementPem = $proof['agreement_public_key_pem'] ?? null;
        if (!is_string($signingPem) || !is_string($agreementPem)) {
            throw new RuntimeException('Both role-specific public keys are required.');
        }
        $signing = self::p256PublicKey($signingPem);
        $agreement = self::p256PublicKey($agreementPem);
        $signingDetails = openssl_pkey_get_details($signing);
        $agreementDetails = openssl_pkey_get_details($agreement);
        if (!is_array($signingDetails) || !is_array($agreementDetails)
            || !is_array($signingDetails['ec'] ?? null) || !is_array($agreementDetails['ec'] ?? null)) {
            throw new RuntimeException('P-256 public-key details are unavailable.');
        }
        $normalizePoint = static function (array $details): string {
            $x = $details['ec']['x'] ?? null;
            $y = $details['ec']['y'] ?? null;
            if (!is_string($x) || !is_string($y) || $x === '' || $y === '' || strlen($x) > 32 || strlen($y) > 32) {
                throw new RuntimeException('P-256 public-key coordinates are invalid.');
            }
            return str_pad($x, 32, "\0", STR_PAD_LEFT) . str_pad($y, 32, "\0", STR_PAD_LEFT);
        };
        $signingRaw = $normalizePoint($signingDetails);
        $agreementRaw = $normalizePoint($agreementDetails);
        if (hash_equals($signingRaw, $agreementRaw)) {
            throw new RuntimeException('Role-specific public keys are invalid or duplicated.');
        }

        $proofKind = $proof['proof_kind'] ?? 'ios-reservation-signature';
        if (!in_array($proofKind, ['ios-reservation-signature', 'android-key-attestation'], true)) {
            throw new RuntimeException('Unsupported reservation proof type.');
        }
        if ($proofKind === 'ios-reservation-signature') {
            $expectedAssurance = $proof['hardware_assurance'] ?? null;
            if ($expectedAssurance !== 'secure-enclave') {
                throw new RuntimeException('iOS proof must declare its actual Secure Enclave keyset assurance.');
            }
            $keysetDigestForProof = self::keysetDigest($signingRaw, $agreementRaw, $expectedAssurance);
            $signature = self::decodeBase64Url($proof['reservation_signature'] ?? '');
            if (strlen($signature) !== 64) throw new RuntimeException('Reservation proof signature must be ES256 JOSE r||s.');
            $transcript = self::DOMAIN . $challenge . $keysetDigestForProof;
            if (openssl_verify($transcript, self::joseToDer($signature), $signing, OPENSSL_ALGO_SHA256) !== 1) {
                throw new RuntimeException('Reservation proof of signing-key possession was rejected.');
            }
        }

        $assurance = ($this->verifyPlatformEvidence)($ownerId, $reservation, $proof, [
            'signing_public_key' => $signingDetails,
            'agreement_public_key' => $agreementDetails,
            'proof_kind' => $proofKind,
        ]);
        if (!is_string($assurance)
            || !in_array($assurance, ['android-strongbox', 'android-tee-qualified', 'strongbox', 'tee', 'secure-enclave', 'software', 'owner-approved'], true)) {
            throw new RuntimeException('Platform evidence did not satisfy a configured assurance policy.');
        }

        $signingDer = self::pemDer($signingPem);
        $agreementDer = self::pemDer($agreementPem);
        $keysetDigest = self::keysetDigest($signingRaw, $agreementRaw, $assurance);

        return [
            'signing_spki_sha256' => hash('sha256', $signingDer),
            'agreement_spki_sha256' => hash('sha256', $agreementDer),
            'keyset_sha256' => $keysetDigest,
            'assurance' => $assurance,
            'receipt_id' => bin2hex(random_bytes(16)),
        ];
    }

    private static function keysetDigest(string $signingRaw, string $agreementRaw, string $assurance): string
    {
        $signingKid = 'master-signing-' . hash('sha256', $signingRaw);
        $agreementKid = 'master-key-agreement-' . hash('sha256', $agreementRaw);
        $transcript = "SENTRYIQ-MASTER-KEYSET-V1\n";
        foreach ([$signingKid, 'ES256', $signingRaw, $agreementKid, 'ECDH-ES', $agreementRaw, $assurance] as $field) {
            $transcript .= pack('N', strlen($field)) . $field;
        }
        return hash('sha256', $transcript);
    }

    private static function p256PublicKey(string $pem): \OpenSSLAsymmetricKey
    {
        $key = openssl_pkey_get_public($pem);
        $details = $key === false ? false : openssl_pkey_get_details($key);
        if ($key === false || !is_array($details)
            || ($details['type'] ?? null) !== OPENSSL_KEYTYPE_EC
            || ($details['bits'] ?? null) !== 256
            || (($details['ec']['curve_name'] ?? null) !== 'prime256v1')) {
            throw new RuntimeException('Public key must be a valid P-256 SubjectPublicKeyInfo key.');
        }
        return $key;
    }

    private static function pemDer(string $pem): string
    {
        $body = preg_replace('/-----BEGIN PUBLIC KEY-----|-----END PUBLIC KEY-----|\s+/', '', $pem);
        $der = is_string($body) ? base64_decode($body, true) : false;
        if (!is_string($der) || strlen($der) !== 91) throw new RuntimeException('Malformed public-key SPKI encoding.');
        return $der;
    }

    private static function decodeBase64Url(mixed $encoded): string
    {
        if (!is_string($encoded) || !preg_match('/^[A-Za-z0-9_-]+$/D', $encoded)) {
            throw new RuntimeException('Malformed base64url proof material.');
        }
        $padded = $encoded . str_repeat('=', (4 - strlen($encoded) % 4) % 4);
        $decoded = base64_decode(strtr($padded, '-_', '+/'), true);
        if (!is_string($decoded)) throw new RuntimeException('Malformed base64url proof material.');
        return $decoded;
    }

    private static function joseToDer(string $signature): string
    {
        $integer = static function (string $value): string {
            $value = ltrim($value, "\0");
            if ($value === '') $value = "\0";
            if ((ord($value[0]) & 0x80) !== 0) $value = "\0" . $value;
            return "\x02" . chr(strlen($value)) . $value;
        };
        $r = $integer(substr($signature, 0, 32));
        $s = $integer(substr($signature, 32, 32));
        $body = $r . $s;
        return "\x30" . chr(strlen($body)) . $body;
    }
}
