<?php

declare(strict_types=1);

require_once __DIR__ . '/../app/Security/OwnerIdentityContinuityStore.php';
require_once __DIR__ . '/../app/Security/OwnerIdentityContinuityApi.php';
require_once __DIR__ . '/../app/Security/OwnerIdentityActivationProofVerifier.php';

use SentryIQ\Security\OwnerIdentityContinuityStore;

if (($argv[1] ?? '') === 'reserve-worker') {
    try {
        $worker = new OwnerIdentityContinuityStore((string)$argv[2]);
        $worker->reserve((string)$argv[3], (int)$argv[4]);
        exit(0);
    } catch (Throwable) {
        exit(1);
    }
}

function continuityAssert(bool $ok, string $message): void
{
    if (!$ok) throw new RuntimeException($message);
}
function continuityDecodePayload(string $encoded): array
{
    $padded = $encoded . str_repeat('=', (4 - strlen($encoded) % 4) % 4);
    $raw = base64_decode(strtr($padded, '-_', '+/'), true);
    if (!is_string($raw)) throw new RuntimeException('Invalid signed continuity payload encoding.');
    $decoded = json_decode($raw, true, 16, JSON_THROW_ON_ERROR);
    if (!is_array($decoded)) throw new RuntimeException('Signed continuity payload is not an object.');
    return $decoded;
}

function continuityReject(callable $call, string $message): void
{
    try { $call(); } catch (Throwable) { return; }
    throw new RuntimeException($message);
}

$dir = sys_get_temp_dir() . '/sentryiq-continuity-' . bin2hex(random_bytes(8));
if (!mkdir($dir, 0700) || !chmod($dir, 0700)) throw new RuntimeException('Unable to create continuity test directory.');
try {
    $store = new OwnerIdentityContinuityStore($dir);
    continuityReject(fn() => $store->status('owner-missing'), 'Missing owner must be UNKNOWN, not first use.');
    $initial = $store->provisionOwner('owner-test-001', 1000);
    continuityAssert($initial['state'] === 'UNINITIALIZED' && $initial['sequence'] === 1, 'Explicit provisioning must create sequence 1.');
    continuityReject(fn() => $store->provisionOwner('owner-test-001', 1001), 'Owner provisioning must not be repeatable.');

    $reserved = $store->reserve('owner-test-001', 1002);
    continuityAssert($reserved['state'] === 'SETUP_RESERVED' && $reserved['sequence'] === 2, 'Reservation must be durable and monotonic.');
    continuityAssert(strlen($reserved['reservation']['challenge']) === 43, 'Reservation challenge must contain 32 random bytes.');
    $retriedReservation = $store->reserve('owner-test-001', 1003);
    continuityAssert(
        $retriedReservation['sequence'] === $reserved['sequence']
        && $retriedReservation['reservation']['id'] === $reserved['reservation']['id']
        && $retriedReservation['reservation']['challenge'] === $reserved['reservation']['challenge']
        && $retriedReservation['reservation']['reserved_at'] === $reserved['reservation']['reserved_at'],
        'A lost reservation response must replay the exact durable reservation without minting a new challenge.'
    );
    continuityReject(
        fn() => $store->activate('owner-test-001', $reserved['reservation']['id'], [
            'signing_spki_sha256' => str_repeat('a', 64),
            'agreement_spki_sha256' => str_repeat('b', 64),
            'keyset_sha256' => str_repeat('c', 64),
            'assurance' => 'owner-approved',
            'receipt_id' => str_repeat('d', 32),
        ], 1001),
        'Activation timestamp must not precede the durable reservation.'
    );
    continuityReject(fn() => $store->activate('owner-test-001', str_repeat('0', 32), [], 1004), 'Wrong reservation must not activate.');

    $activation = [
        'signing_spki_sha256' => str_repeat('a', 64),
        'agreement_spki_sha256' => str_repeat('b', 64),
        'keyset_sha256' => str_repeat('c', 64),
        'assurance' => 'owner-approved',
        'receipt_id' => str_repeat('d', 32),
    ];
    $active = $store->activate('owner-test-001', $reserved['reservation']['id'], $activation, 1005);
    continuityAssert($active['state'] === 'ACTIVE' && $active['sequence'] === 3, 'Activation must bind the keyset and increment sequence.');
    $replayedActivation = $store->activate('owner-test-001', $reserved['reservation']['id'], $activation, 1006);
    continuityAssert($replayedActivation['sequence'] === 3, 'Exact activation replay must be idempotent without incrementing sequence.');
    $retriedProofActivation = $activation;
    $retriedProofActivation['receipt_id'] = str_repeat('f', 32);
    $retriedAfterLostResponse = $store->activate('owner-test-001', $reserved['reservation']['id'], $retriedProofActivation, 1007);
    continuityAssert(
        $retriedAfterLostResponse['activation']['receipt_id'] === $activation['receipt_id']
        && $retriedAfterLostResponse['activation']['activated_at'] === 1005,
        'A verified retry with the same keyset must return the original committed receipt after a lost response.'
    );
    $conflictingActivation = $activation;
    $conflictingActivation['keyset_sha256'] = str_repeat('e', 64);
    continuityReject(
        fn() => $store->activate('owner-test-001', $reserved['reservation']['id'], $conflictingActivation, 1007),
        'A changed keyset must not be accepted as an activation replay.'
    );
    continuityAssert($store->status('owner-test-001')['activation']['keyset_sha256'] === str_repeat('c', 64), 'Active identity must persist across store reconstruction.');
    continuityReject(fn() => $store->reserve('owner-test-001', 1006), 'Active owner must never return to first-use state.');

    // Every assurance label accepted by activation must also survive registry reload.
    foreach (['android-strongbox', 'android-tee-qualified'] as $index => $assurance) {
        $owner = 'owner-assurance-' . $index;
        $store->provisionOwner($owner, 1500 + $index * 10);
        $reservation = $store->reserve($owner, 1501 + $index * 10);
        $assured = $activation;
        $assured['assurance'] = $assurance;
        $assured['receipt_id'] = str_repeat((string)($index + 5), 32);
        $store->activate($owner, $reservation['reservation']['id'], $assured, 1502 + $index * 10);
        continuityAssert(
            $store->status($owner)['activation']['assurance'] === $assurance,
            'Accepted platform assurance must remain readable after registry reload.'
        );
    }

    $interrupted = $store->provisionOwner('owner-test-002', 2000);
    $pending = $store->reserve('owner-test-002', 2001);
    continuityReject(
        fn() => $store->requireRecovery('owner-test-002', $pending['reservation']['id'], 2000),
        'Recovery timestamp must not precede the durable reservation.'
    );
    $recovery = $store->requireRecovery('owner-test-002', $pending['reservation']['id'], 2002);
    continuityAssert($recovery['state'] === 'RECOVERY_REQUIRED' && $recovery['sequence'] === 3, 'Interrupted setup must require recovery.');
    continuityReject(fn() => $store->reserve('owner-test-002', 2003), 'Recovery-required owner must not be reset to first use.');

    // Verify the concrete P-256 reservation proof verifier against a real keypair.
$store->provisionOwner('owner-proof-001', 3500);
$proofReservation = $store->reserve('owner-proof-001', 3501);
$signingKey = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
$signingDetails = openssl_pkey_get_details($signingKey);
continuityAssert(is_array($signingDetails), 'P-256 signing test key must expose public details.');
$agreementKey = false;
$agreementDetails = false;
for ($attempt = 0; $attempt < 5; $attempt++) {
    $candidateKey = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
    $candidateDetails = $candidateKey === false ? false : openssl_pkey_get_details($candidateKey);
    if (!is_array($candidateDetails)) continue;
    $signingPoint = str_pad($signingDetails['ec']['x'], 32, "\0", STR_PAD_LEFT)
        . str_pad($signingDetails['ec']['y'], 32, "\0", STR_PAD_LEFT);
    $candidatePoint = str_pad($candidateDetails['ec']['x'], 32, "\0", STR_PAD_LEFT)
        . str_pad($candidateDetails['ec']['y'], 32, "\0", STR_PAD_LEFT);
    if (!hash_equals($signingPoint, $candidatePoint)) {
        $agreementKey = $candidateKey;
        $agreementDetails = $candidateDetails;
        break;
    }
}
continuityAssert(is_array($agreementDetails), 'P-256 agreement test key must be distinct from the signing key.');
$signingPem = $signingDetails['key'];
$agreementPem = $agreementDetails['key'];
$challenge = base64_decode(strtr($proofReservation['reservation']['challenge'] . str_repeat('=', (4 - strlen($proofReservation['reservation']['challenge']) % 4) % 4), '-_', '+/'), true);
$signingRaw = str_pad($signingDetails['ec']['x'], 32, "\0", STR_PAD_LEFT)
    . str_pad($signingDetails['ec']['y'], 32, "\0", STR_PAD_LEFT);
$agreementRaw = str_pad($agreementDetails['ec']['x'], 32, "\0", STR_PAD_LEFT)
    . str_pad($agreementDetails['ec']['y'], 32, "\0", STR_PAD_LEFT);
$signingKid = 'master-signing-' . hash('sha256', $signingRaw);
$agreementKid = 'master-key-agreement-' . hash('sha256', $agreementRaw);
$keysetTranscript = "SENTRYIQ-MASTER-KEYSET-V1\n";
foreach ([$signingKid, 'ES256', $signingRaw, $agreementKid, 'ECDH-ES', $agreementRaw, 'secure-enclave'] as $field) {
    $keysetTranscript .= pack('N', strlen($field)) . $field;
}
$proofTranscript = "SENTRYIQ-OWNER-IDENTITY-RESERVATION-PROOF-V1\n" . $challenge . hash('sha256', $keysetTranscript);
continuityAssert(openssl_sign($proofTranscript, $derSignature, $signingKey, OPENSSL_ALGO_SHA256), 'P-256 test reservation proof must sign.');
$derOffset = 2;
if (ord($derSignature[1]) & 0x80) $derOffset = 2 + (ord($derSignature[1]) & 0x7f);
$derOffset += 2;
$rLength = ord($derSignature[$derOffset - 1]);
$r = substr($derSignature, $derOffset, $rLength);
$derOffset += $rLength;
$sLength = ord($derSignature[$derOffset + 1]);
$sValue = substr($derSignature, $derOffset + 2, $sLength);
$r = str_pad(ltrim($r, "\0"), 32, "\0", STR_PAD_LEFT);
$sValue = str_pad(ltrim($sValue, "\0"), 32, "\0", STR_PAD_LEFT);
$joseSignature = $r . $sValue;
$encodeUrl = static fn(string $value): string => rtrim(strtr(base64_encode($value), '+/', '-_'), '=');
$proofVerifier = new \SentryIQ\Security\OwnerIdentityActivationProofVerifier(
    static fn(string $owner, array $reservation, array $proof, array $keys): string => 'secure-enclave'
);
$verifiedActivation = $proofVerifier('owner-proof-001', $proofReservation['reservation'], [
    'signing_public_key_pem' => $signingPem,
    'agreement_public_key_pem' => $agreementPem,
    'reservation_signature' => $encodeUrl($joseSignature),
    'hardware_assurance' => 'secure-enclave',
], 3502);
continuityAssert($verifiedActivation['assurance'] === 'secure-enclave', 'Platform assurance must come from the configured verifier.');
continuityAssert(strlen($verifiedActivation['keyset_sha256']) === 64, 'Verifier must calculate the cross-platform keyset digest.');
$androidVerifier = new \SentryIQ\Security\OwnerIdentityActivationProofVerifier(
    static function (string $owner, array $reservation, array $proof, array $keys): string {
        if (($proof['proof_kind'] ?? null) !== 'android-key-attestation') {
            throw new RuntimeException('Android attestation policy must receive the explicit proof type.');
        }
        return 'android-strongbox';
    }
);
$androidActivation = $androidVerifier('owner-proof-001', $proofReservation['reservation'], [
    'proof_kind' => 'android-key-attestation',
    'signing_public_key_pem' => $signingPem,
    'agreement_public_key_pem' => $agreementPem,
    'attestation_chains' => ['signing' => ['fixture'], 'agreement' => ['fixture']],
], 3502);
continuityAssert($androidActivation['assurance'] === 'android-strongbox', 'Android attestation assurance must be returned by the platform policy callback.');
$badProof = $encodeUrl(str_repeat("\0", 64));
continuityReject(fn() => $proofVerifier('owner-proof-001', $proofReservation['reservation'], [
    'signing_public_key_pem' => $signingPem,
    'agreement_public_key_pem' => $agreementPem,
    'reservation_signature' => $badProof,
    'hardware_assurance' => 'secure-enclave',
], 3503), 'Invalid reservation signature must be rejected.');

$store->provisionOwner('owner-api-001', 4000);
    $continuityApi = new \SentryIQ\Security\OwnerIdentityContinuityApi(
        $store,
        'owner-api-001',
        static fn(string $ownerId, string $transcript): array => [
            'kid' => 'continuity-test-signer',
            'signature' => str_repeat('A', 86),
        ],
        static function (string $ownerId, array $reservation, array $proof, int $now): array {
            static $receiptCounter = 0;
            if (($proof['proof'] ?? null) !== 'valid') throw new RuntimeException('Invalid fixture proof.');
            return [
                'signing_spki_sha256' => str_repeat('1', 64),
                'agreement_spki_sha256' => str_repeat('2', 64),
                'keyset_sha256' => str_repeat('3', 64),
                'assurance' => 'owner-approved',
                'receipt_id' => str_pad(dechex(++$receiptCounter), 32, '0', STR_PAD_LEFT),
            ];
        }
    );
    $signedStatus = $continuityApi->status(4001);
    continuityAssert($signedStatus['signer_kid'] === 'continuity-test-signer', 'Continuity status must carry the provisioned signer key ID.');
    $statusPayload = continuityDecodePayload($signedStatus['payload_base64url']);
    continuityAssert($statusPayload['state'] === 'UNINITIALIZED' && $statusPayload['owner_id'] === 'owner-api-001', 'Signed status payload must bind owner and lifecycle state.');
    $signedReservation = $continuityApi->reserve(4002);
    $reservationPayload = continuityDecodePayload($signedReservation['payload_base64url']);
    $signedReservationRetry = $continuityApi->reserve(4003);
    $reservationRetryPayload = continuityDecodePayload($signedReservationRetry['payload_base64url']);
    continuityAssert(
        $reservationRetryPayload['sequence'] === $reservationPayload['sequence']
        && $reservationRetryPayload['reservation']['id'] === $reservationPayload['reservation']['id']
        && $reservationRetryPayload['reservation']['challenge'] === $reservationPayload['reservation']['challenge'],
        'API retry after a lost reservation response must return the same signed reservation.'
    );
    $apiReservationId = $reservationPayload['reservation']['id'];
    $signedActive = $continuityApi->activate($apiReservationId, ['proof' => 'valid'], 4003);
    $activePayload = continuityDecodePayload($signedActive['payload_base64url']);
    continuityAssert($activePayload['state'] === 'ACTIVE', 'API must activate only after the configured proof verifier returns a keyset descriptor.');
    $signedReplay = $continuityApi->activate($apiReservationId, ['proof' => 'valid'], 4004);
    $replayPayload = continuityDecodePayload($signedReplay['payload_base64url']);
    continuityAssert($replayPayload['state'] === 'ACTIVE' && $replayPayload['sequence'] === 3, 'Exact signed activation retry must remain idempotent.');
    continuityAssert($replayPayload['activation']['receipt_id'] === $activePayload['activation']['receipt_id'], 'Exact activation retry must preserve the originally committed receipt even when proof verification mints a new candidate receipt.');

    $store->provisionOwner('owner-race-001', 3000);
    $workers = [];
    for ($i = 0; $i < 2; $i++) {
        $command = [PHP_BINARY, __FILE__, 'reserve-worker', $dir, 'owner-race-001', '3001'];
        $process = proc_open($command, [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
        if (!is_resource($process)) throw new RuntimeException('Unable to launch concurrent continuity reservation.');
        fclose($pipes[0]);
        $workers[] = ['process' => $process, 'pipes' => $pipes];
    }
    $statuses = [];
    foreach ($workers as $worker) {
        stream_get_contents($worker['pipes'][1]);
        stream_get_contents($worker['pipes'][2]);
        fclose($worker['pipes'][1]);
        fclose($worker['pipes'][2]);
        $statuses[] = proc_close($worker['process']);
    }
    sort($statuses);
    continuityAssert($statuses === [0, 0], 'Concurrent retries must both resolve to the single durable reservation.');
    continuityAssert($store->status('owner-race-001')['state'] === 'SETUP_RESERVED', 'The winning reservation must remain durable.');

    $path = $dir . '/.owner-identity-continuity.json';
    continuityAssert(is_file($path) && (((fileperms($path) ?: 0) & 0777) === 0600), 'Registry must be persisted owner-only.');
    $corrupt = $dir . '/corrupt';
    if (!mkdir($corrupt, 0700) || !chmod($corrupt, 0700)) throw new RuntimeException('Unable to create corrupt-state fixture.');
    file_put_contents($corrupt . '/.owner-identity-continuity.json', '{"version":99,"owners":[]}');
    $store2 = new OwnerIdentityContinuityStore($corrupt);
    continuityReject(fn() => $store2->status('owner-test-001'), 'Corrupt registry must fail closed, not reset continuity state.');
    foreach (glob($corrupt . '/.*') ?: [] as $file) if (is_file($file) && !is_link($file)) @unlink($file);
    @rmdir($corrupt);
} finally {
    foreach (glob($dir . '/.*') ?: [] as $file) if (is_file($file) && !is_link($file)) @unlink($file);
    @rmdir($dir);
}
echo "Owner identity continuity store tests passed.\n";
