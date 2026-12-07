# Phase 3.2 — Durable owner identity continuity protocol

**Status:** Server-side implementation slice committed; runtime provisioning, native client integration, rollback protection, and physical-device qualification remain outstanding.  
**Scope:** Establish whether a master identity has ever been initialized for an immutable SentryIQ owner, including after app-data deletion, reinstall, restore, device replacement, or interrupted setup.  
**Gate:** This protocol must be implemented and independently reviewed before Phase 3.2 can be accepted.

## 1. Problem and security requirement

The native stores can reliably distinguish an intact keyset, an interrupted/partial keyset, and an empty platform keystore on the current installation. They cannot infer from an empty keystore that the owner has never initialized a master identity. Android Keystore entries may disappear with app uninstall or UID changes; local preferences and app files can be cleared; a local “initialized” boolean is not an independent continuity authority. Protected trust-state absence is a useful fail-closed signal, but is not proof of first use.

Therefore, `NEVER_INITIALIZED` must not be derived from local key absence, app install state, a resettable preference, or a missing trust bundle. Unknown or unavailable continuity evidence must continue to block key creation.

## 2. Authority and owner binding

The authoritative record is keyed by the independently provisioned immutable owner ID, not by username, device-supplied owner text, app installation ID, or a mutable display name. The authenticated server session resolves the owner ID using the existing private runtime callback. The continuity service must reject caller-supplied owner IDs and must not accept owner identity from a bootstrap response.

The record must live in durable server-side private storage or a transactional database with equivalent durability and concurrency guarantees. It must be outside the document root, access-controlled, integrity-checked, and backed up under the owner's operational retention policy. Corrupt, missing-after-initialization, unsupported-version, permission, or storage errors must fail closed; they must never be interpreted as virgin state.

## 3. Monotonic state machine

The minimum state machine is:

```text
UNINITIALIZED
    |
    | authenticated owner action + atomic reservation
    v
SETUP_RESERVED
    |                  \
    | verified commit  \ interrupted, expired, device lost,
    v                    \ or unverifiable completion
ACTIVE                   v
                    RECOVERY_REQUIRED
```

- `UNINITIALIZED` is the only state that may authorize a first setup reservation. It is represented by a positively verified, durable, owner-bound registry response—not by absence of a local record.
- Reservation is an atomic compare-and-set. At most one reservation may exist for an owner. Concurrent first-run clients resolve to the same durable reservation; retrying after a lost response returns the original reservation ID and challenge without advancing the sequence or minting a replacement. Competing keysets remain blocked by the same challenge-bound proof and activation checks.
- `SETUP_RESERVED` is durable before the native key-generation operation starts. It contains a random one-time reservation identifier, server challenge, creation time, protocol version, and owner binding. The reservation does not silently expire back to `UNINITIALIZED`.
- `ACTIVE` is written only after the server verifies the final owner/device proof, keyset digest, both role-specific public keys, and required platform assurance evidence. The record binds the exact key IDs, SPKI fingerprints, keyset digest, assurance classification, and activation receipt.
- Any interrupted or ambiguous reservation becomes `RECOVERY_REQUIRED`; it is never automatically cleared or reset to virgin state. A retry may resume only the exact reserved ceremony if the original private keys and reservation proof remain available.
- Returning an owner to `UNINITIALIZED`, replacing an active identity, or clearing a stuck reservation belongs exclusively to a separately authenticated and audited recovery ceremony (Phase 3.7).

## 4. Required ceremony

1. The consuming app obtains fresh owner authentication and an explicit owner-start action.
2. The app requests a reservation from the authenticated continuity service. The service resolves the owner from the session, atomically reserves the owner record, and returns a bounded, one-use challenge.
3. Native key generation is bound to that reservation challenge wherever the platform supports it. The Android attestation challenge must be derived from the reservation; platform evidence must be verified server-side against an independently provisioned policy. iOS evidence must be evaluated against an explicitly documented Apple-supported device/app assurance mechanism; an App Attest assertion must not be described as direct attestation of a particular Secure Enclave P-256 private key unless the implementation actually establishes that binding.
4. The native client submits the two public SPKI descriptors, role-specific key IDs, keyset digest, assurance evidence, reservation identifier, and a proof-of-possession signature over a domain-separated transcript containing the owner ID, reservation challenge, and complete keyset descriptor.
5. The service verifies the reservation is still the exact outstanding reservation, checks both keys and their roles/algorithms, validates platform evidence under the provisioned policy, verifies proof of possession, then atomically transitions the record to `ACTIVE` and issues a durable receipt.
6. The app may display “master identity ready” only after it has both reloaded the hardware keys locally and received the matching activation receipt. A local keyset without a matching active server record is not an accepted owner identity.

The reservation and activation requests must be idempotent only for the exact same reservation and keyset digest. Replays, changed keys, a different reservation, expired challenge, owner mismatch, or concurrent competing keyset must fail closed and be auditable.

## 5. Trust in continuity responses

A continuity status response is security-sensitive. HTTPS and the authenticated session are necessary transport controls but must not silently replace the project's independent trust model. The native client must validate the response using an independently provisioned server/registry signing key or an equivalent explicitly approved channel binding. The response transcript must bind:

- protocol and schema version;
- immutable owner ID;
- monotonic state and server sequence;
- reservation ID and challenge, when present;
- keyset digest and both public-key fingerprints, when active;
- issue time and bounded validity;
- signer key ID and signature.

A stale, unsigned, incorrectly owner-bound, replayed, or unverifiable response is `UNKNOWN`, never `NEVER_INITIALIZED`. Key rotation of the response signer must follow the independently pinned registry rotation policy.

## 6. Platform-specific assurance boundary

Android hardware key attestation and StrongBox/TEE classification must be verified against the challenge and app-owned policy. A caller-provided boolean or a certificate chain without full challenge, key, security-level, and trust validation is not sufficient.

iOS Secure Enclave key generation must retain passcode-bound, device-only Keychain protection. The chosen continuity evidence mechanism must state exactly what it proves. Do not infer Secure Enclave private-key attestation from App Attest, DeviceCheck, a Keychain accessibility class, or successful CryptoKit key creation alone. If the platform cannot provide equivalent key attestation, record that limitation and require the owner's approved alternative assurance policy rather than claiming parity with Android.

## 7. Storage and operational requirements

- Use a database transaction with a unique owner key or the repository's private atomic-file/lock pattern; lock scope must cover read, state transition, and durable commit.
- Never delete or overwrite malformed state to “repair” it. Preserve evidence and require recovery.
- Enforce strict schema, size, permission, symlink, path, and capacity checks.
- Persist audit events for reservation, activation, rejection, and recovery, without logging private keys, raw attestation secrets, or authentication tokens.
- Do not let bootstrap approval receipts or a current trust bundle implicitly initialize or reset continuity state; those are separate authorities and ceremonies.
- Backups/restores must preserve monotonic state. Restoring an older snapshot must not roll an owner from `ACTIVE` or `SETUP_RESERVED` to `UNINITIALIZED`; use database monotonic sequence/replication controls or an external append-only anchor.

## 8. Required tests and acceptance

- New owner: verified status is `UNINITIALIZED`; exactly one reservation succeeds.
- Two concurrent first-run requests: exactly one reservation succeeds.
- Reservation persists across process restart, app reinstall, and server restart.
- A reservation never expires or disappears back to virgin state.
- Interrupted key creation, missing one key, invalid attestation, failed proof, or failed activation remains reserved/recovery-required.
- A successful activation binds both public keys and the exact keyset digest; subsequent status is `ACTIVE`.
- Reinstall or cleared app data with an active record never yields `UNINITIALIZED`.
- Stale, replayed, wrong-owner, wrong-sequence, unsigned, or tampered continuity responses are rejected.
- Corrupt state, permission failure, unavailable storage, backup rollback, and signer rotation fail closed.
- Recovery is a distinct owner-authorized flow; ordinary bootstrap and setup retry cannot clear state.
- Android and iOS tests prove their actual platform evidence semantics; hosted simulators are not physical-device qualification.

## 9. Current repository gap and implementation boundary

The native setup coordinators require a verified continuity state and a non-optional 32-byte reservation challenge. The Android companion now builds its continuity client from independently provisioned signer pins, verifies the signed status, requests a durable server reservation after explicit owner confirmation, and passes the exact returned challenge to Android Keystore key generation. The iOS library exposes the matching continuity client and coordinator contract, but there is no consuming iOS application target. The PHP owner-bootstrap API authenticates the owner and issues bootstrap approval challenges/receipts, but it does not maintain this monotonic identity lifecycle. The existing bootstrap challenge store is short-lived and purpose-bound to release-root approval; it must not be repurposed as the durable identity registry.

No production owner ID, registry signing material, continuity signing key, or platform attestation policy is inferred or generated by this contract. The app must remain fail-closed until the owner-provisioned trust configuration and continuity authority are independently reviewed.

## 10. Implemented server-side code slice

The repository now contains:

- `OwnerIdentityContinuityStore`: private, atomic, lock-protected owner lifecycle records with explicit provisioning, one-time reservation, idempotent retrieval of the exact existing reservation after interrupted HTTP delivery, exact idempotent activation, and a recovery-required transition. Activation retries after a lost response re-verify the proof but return the original committed receipt when both SPKI fingerprints, keyset digest, and assurance are unchanged; a newly generated candidate receipt ID does not turn that exact retry into a conflict. Missing owners are UNKNOWN; malformed schemas, unsafe paths, and non-private state fail closed.
- `OwnerIdentityContinuityApi`: authenticated-owner facade that signs exact response bytes with a separately provisioned continuity response signer and delegates activation proof / platform-evidence verification to a required verifier.\n- `OwnerIdentityActivationProofVerifier`: concrete P-256/SPKI validation, reservation-challenge ES256 proof-of-possession verification, cross-platform keyset digest calculation, and mandatory platform-evidence policy callback. The callback—not the client—selects the accepted assurance label. Android StrongBox/qualified-TEE labels are retained exactly; iOS proof-of-possession is not represented as Secure Enclave attestation.
- `api/owner-identity-continuity.php`: fresh-session, CSRF-protected GET status and POST reserve/activate endpoint. It requires an already-provisioned private registry directory and the continuity response signer / platform-evidence policy callbacks; it does not create owner records or storage on demand.
- `bin/provision-owner-identity-continuity.php`: CLI-only explicit owner provisioning using the trusted account-to-owner resolver; no public request can provision an owner.
- `tests/owner_identity_continuity_store.test.php`: state transition, corruption, exact replay, signed-response envelope, real P-256 reservation proof, invalid-signature rejection, and concurrent reservation tests. The PHP CI workflow executes this test.\n- Android `createInitialMasterKeyset(attestationChallenge:)` now accepts the exact 32-byte server reservation challenge and places it in both key-attestation requests; the setup coordinator forwards it. `OwnerIdentityContinuityEnvelopeVerifier` checks the pinned signer, exact signed bytes, owner binding, bounded validity, state schema, and sequence floor; `OwnerIdentityContinuityHttpClient` supplies authenticated GET/reserve/activate transport.\n- iOS `proveReservationChallenge` signs a domain-separated reservation transcript bound to the complete keyset digest with the newly created Secure Enclave signing key and returns the proof in the setup result. `OwnerIdentityContinuityEnvelopeVerifier` and `OwnerIdentityContinuityHTTPClient` validate the pinned response signature and provide authenticated GET/reserve/activate transport. This proves key possession only; the server policy must separately assess the available Apple platform evidence.

The API deliberately remains unavailable until the runtime supplies `sign_identity_continuity_response` and `verify_platform_identity_evidence`. The CLI provisioning command also requires the existing trusted account-to-owner mapping. These callbacks are security authorities, not defaults: the example runtime throws until provisioned. Android now wires signed status verification and reservation into the companion's explicit first-run key-creation ceremony; activation proof submission and ACTIVE receipt verification remain outstanding. No iOS consuming application target exists. Android now has `ProtectedOwnerContinuitySequenceStore` (AES-GCM protected by Android Keystore in no-backup storage), and iOS has `OwnerIdentityContinuitySequenceStore` (owner-scoped Keychain generic-password record). Both continuity HTTP clients accept an optional sequence store and, when configured, load its durable floor before response verification and persist/read back the accepted sequence only after signature/schema/owner/freshness checks pass. These are device-local replay controls, not remote anti-rollback anchors; sequence-store loss or reinstall still requires fail-closed resynchronization. Tests cover Android store and iOS owner scoping/monotonic behavior. The platform-evidence callback still needs an owner-approved, independently reviewed policy, and the file-backed registry still needs deployment-level backup/rollback protection. Thus this is an implemented server/native integration slice, not completion or acceptance of Phase 3.2.


## Native sequence/status integration update

Android and iOS continuity HTTP clients optionally integrate their protected sequence stores: load the persisted replay floor, verify the signed response against it, and save/read back only a strictly newer accepted sequence. Repeated status reads at the same sequence remain valid without rewriting the monotonic store. Android also includes `OwnerIdentityContinuityStatusProvider`, which maps verified signed server status into the setup coordinator's narrow continuity gate: only `UNINITIALIZED` maps to `NEVER_INITIALIZED`; reserved, active, and recovery-required states map to previously initialized; transport or verification errors map to `UNKNOWN`. The companion Application intentionally remains unprovisioned until owner-specific signer pins and platform policy are supplied, so this helper is ready for integration but does not enable first-run setup by default.


## First-run gate mapping regression coverage

The Android and iOS native continuity status providers now expose a pure mapping function and have focused unit tests for every verified lifecycle state. Only `UNINITIALIZED` maps to `NEVER_INITIALIZED`; `SETUP_RESERVED`, `ACTIVE`, and `RECOVERY_REQUIRED` all map to `PREVIOUSLY_INITIALIZED`. Provider transport, signature, owner-binding, freshness, or durable-sequence failures map to `UNKNOWN` in the asynchronous/synchronous provider boundary and cannot authorize first-run. Android and iOS additionally have focused tests proving continuity-client exceptions and transport failures become `UNKNOWN` and cannot authorize first-run. These tests exercise the lifecycle mapping and fail-closed boundary without networking or provisioned signer material; they do not constitute server/native end-to-end qualification or production trust provisioning.


## Registry assurance-label consistency regression

The activation verifier can return the platform-policy labels `android-strongbox` and `android-tee-qualified`. The persistent registry schema now accepts those same labels when reloading ACTIVE records; regression coverage activates both classifications and reads each record back through the store. This prevents a valid activation from making subsequent status reads fail closed due to an inconsistent schema allowlist.


## Activation replay receipt stability

The authenticated continuity API now handles a repeated activation proof against an already ACTIVE owner by re-verifying the proof and comparing the resulting signing-key fingerprint, agreement-key fingerprint, keyset digest, and assurance classification with the committed activation. If those stable fields match, it returns a newly signed envelope containing the original committed activation receipt; it does not attempt a second store transition or replace the receipt with a newly minted candidate. Conflicting key material or assurance is rejected. Regression coverage deliberately makes the verifier produce a different candidate receipt on each invocation and confirms the replay preserves the original receipt.


## Native signed-record schema hardening

Both platform envelope verifiers now validate lifecycle timestamps inside the signed record, not only the outer envelope validity window. Reserved and recovery records require a positive `reserved_at` no later than `issued_at`; active records additionally require a positive `activated_at` between reservation and issuance. Active assurance labels are checked against the server's supported policy vocabulary, in addition to validating key fingerprints, keyset digest, and receipt ID. This keeps Android and iOS parsing aligned with the persisted server schema and rejects internally inconsistent but correctly signed records.


## Mandatory reservation challenge at native key-generation boundary

Android and iOS setup coordinators now require a non-optional 32-byte server reservation challenge before first master-key generation. They reject malformed challenge material before checking protected trust state or touching the key store, and the exact challenge is passed to the platform key-generation/proof path. The prior optional-challenge path could create local keys after a positive continuity status without binding Android attestation or the iOS possession proof to a durable server reservation; that path is now closed. This enforces the reservation-before-key-creation ordering at the coordinator API boundary. The consuming applications still need to orchestrate the authenticated reserve request and activation ceremony using provisioned trust configuration.


## Android companion reservation integration update

The Android companion now constructs its continuity client from the same independently provisioned registry signer pins used by the protected trust store, with a Keystore-backed no-backup sequence store. Before offering first-run setup it fetches and verifies the signed owner continuity record; only a verified `UNINITIALIZED` record can proceed. On the explicit owner confirmation action, it extracts the authenticated same-origin CSRF token, obtains a signed `SETUP_RESERVED` response, and passes that exact server-issued 32-byte challenge into the Android master-key setup coordinator. The key-generation call is not reached if transport, signature, owner, sequence, state, challenge, CSRF, or trust-state checks fail. A reservation remains durable if local key creation is interrupted.

This is a partial application integration, not end-to-end activation. The companion explicitly labels generated key material as activation-pending and does not claim an ACTIVE owner identity or activation receipt. The remaining Android ceremony work is to create the signed activation proof from the reserved keyset, submit it to the continuity API, verify the returned ACTIVE record, and only then present the identity as established. iOS still exposes the continuity library and coordinator but has no consuming application target to wire. Production signer provisioning, platform attestation policy, remote anti-rollback, and physical-device qualification remain acceptance blockers.


## Key-generation API boundary hardening

The Android Keystore adapter no longer exposes a challenge-free or nullable-challenge key-generation overload. Its coordinator-only creation method requires a non-null 32-byte reservation challenge and is not public to consuming app modules; the setup coordinator is the only production path to it. The iOS Secure Enclave store's raw first-run creation method is likewise internal to the library, leaving the public consuming-app entry point at `OwnerMasterIdentitySetupCoordinator`, which requires verified continuity and the 32-byte reservation challenge before key creation/proof. This closes direct API bypasses around the mandatory reservation ceremony. Unit-test fakes continue to exercise the coordinator boundary without generating real hardware keys.


## Separate continuity response signer provisioning

The Android runtime configuration now requires a dedicated, independently provisioned continuity-response P-256 signer pin set in addition to the registry-anchor pins. The continuity envelope verifier is constructed only from this dedicated set; registry-anchor trust is not silently extended to continuity responses. Empty, duplicate, malformed, or non-P-256 continuity pins are rejected at configuration construction. Production deployment must provision the corresponding response signer key ID and public key through the consuming application's trusted configuration source.


## Android activation proof and ACTIVE receipt wiring

The Android Keystore adapter can now construct an activation proof from the exact existing signing and key-agreement public keys plus both Android Key Attestation certificate chains. Each chain is exported only as public DER certificates encoded base64url; private key material remains inside Android Keystore. The proof identifies the `android-key-attestation-x509-v1` evidence format and includes the reported hardware tier and device keyset digest. The server's provisioned `verify_platform_identity_evidence` callback must validate both chains to an approved root, confirm both attestation challenges equal the signed reservation challenge, bind each leaf key to the submitted SPKI, and enforce verified-boot, patch-level, application identity and device policy. Client-reported assurance is informational only; the server callback chooses the accepted assurance.

The Android companion now submits this proof to the authenticated activation endpoint after key creation. It verifies the signed response is `ACTIVE` and that the activation receipt's signing SPKI fingerprint, agreement SPKI fingerprint and keyset digest match the exact local keyset before presenting the identity as active. If the app is interrupted after key creation but before activation, a subsequent explicit setup action detects the existing local keys and durable `SETUP_RESERVED` server state, then offers a separate owner-confirmed activation retry. It never generates replacement keys. Missing production attestation callback configuration remains fail-closed.


## iOS activation request and receipt contract

The iOS setup coordinator now exports the server activation proof using the exact PHP verifier contract: `proof_kind=ios-reservation-signature`, the two role-specific public SPKI PEMs, the ES256 JOSE signature over the reservation challenge and keyset digest, and the explicit `secure-enclave` assurance declaration. This is proof of possession only; it is not Apple attestation of an arbitrary Secure Enclave key.

The coordinator also provides a single activation method that submits the proof through the authenticated continuity HTTP client. That client verifies the signed envelope, owner binding, freshness and monotonic sequence before the coordinator accepts success. The coordinator then requires the signed ACTIVE receipt to match both SPKI fingerprints, the keyset digest and the Secure Enclave assurance of the exact setup result. A mismatch is an activation failure, not a partially trusted identity. The library API is ready for the consuming iOS app; no consuming iOS application target is currently present in this repository, so the final owner-facing UI hookup remains outstanding.


### Android activation proof wire shape

The Android client sends both certificate paths under the server callback's top-level `proof.attestation_chains` member:

- `attestation_chains.signing[]`: base64url-encoded DER certificates for the signing key
- `attestation_chains.agreement[]`: base64url-encoded DER certificates for the agreement key
- `proof_kind`: `android-key-attestation`
- `signing_public_key_pem` and `agreement_public_key_pem`: exact leaf public keys
- `platform_evidence`: a duplicate, explicitly versioned evidence envelope for future policy evolution

The server-side `verify_platform_identity_evidence` callback receives this structure unchanged. It must independently decode and validate each X.509 path to an operator-provisioned Android attestation root, require the Android Key Attestation extension, match the attestation challenge in both leaf certificates to the exact reserved 32-byte challenge, match each leaf public key to its corresponding submitted SPKI, and enforce the provisioned application identity, verified-boot, device-lock and patch-level policy. It must return the assurance actually established by those checks; it must not trust `hardware_assurance`, `reported_hardware_assurance`, or `device_keyset_digest` supplied by the client. The client additionally checks that the signed ACTIVE receipt's assurance equals its local Keystore tier.
