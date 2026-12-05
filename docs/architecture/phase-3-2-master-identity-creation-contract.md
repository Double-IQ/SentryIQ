# Phase 3.2 — Master-device identity creation and protected key storage

**Status:** Implementation contract; native key-generation and protected-storage primitives exist, end-to-end identity lifecycle integration is in progress.  
**Authority:** The owner's first-run native companion only.  
**Protocol:** P-256 signing (ES256) and separate P-256 key agreement (ECDH-ES).

## 1. Security invariants

1. Master identity creation is an explicit owner-started operation. No login, restore, app launch, failed key lookup, or bootstrap retry may create or replace a master identity.
2. Signing and key-agreement keys are separate, non-exportable hardware-backed keys. Private key bytes never leave Secure Enclave / Android Keystore.
3. The identity is bound to an immutable pair of role-specific key IDs, public SPKI keys, hardware-assurance tier, protocol version, and a domain-separated keyset digest.
4. A partial keyset is an unrecoverable setup interruption, not permission to generate replacements. It enters recovery-required handling.
5. A previously created keyset is loaded and verified; it is never silently overwritten. Explicit reset/replacement belongs to the Phase 3.7 recovery ceremony.
6. Public descriptors may be exported for trust-bundle construction. Private keys, authentication secrets, and attestation challenge material must never be logged or persisted outside the platform keystore.
7. The UI must display the signing and agreement fingerprints separately and identify the actual hardware assurance. It must not label a TEE key as StrongBox or a software key as hardware-backed.

## 2. Existing platform primitives

- iOS: `SecureEnclaveMasterKeyStore.createInitialMasterKeyset(context:)` creates separate Secure Enclave P-256 signing and key-agreement keys, stores device-bound references in Keychain, and exposes public SPKI descriptors. `loadExisting()` fails on a missing/incomplete archive. Passcode-bound user-presence access control is required.
- Android: `AndroidKeystoreMasterKeyStore.createInitialMasterKeyset()` creates separate P-256 signing and agreement aliases, prefers StrongBox, accepts TEE only after the injected attestation policy validates both certificate chains and the fresh challenge, and returns the assurance tier and keyset digest. `loadExisting()` never creates keys and rejects a partial alias pair.
- Both platforms implement the same `SENTRYIQ-MASTER-KEYSET-V1\n` length-prefixed SHA-256 transcript and role-specific key IDs.

These primitives are not, by themselves, a complete owner-facing identity lifecycle. The consuming app must supply the explicit owner-start confirmation, per-use local authentication, identity state presentation, and recovery-required route.

## 3. Required lifecycle coordinator

The platform integration must expose only these operations:

- `inspectIdentity()`: return absent, complete, or incomplete; never mutate storage.
- `createIdentityAfterOwnerConfirmation()`: require a one-shot confirmation token produced by the native owner-confirmation UI; create only when both key slots are absent; return the public descriptor and digest.
- `loadIdentity()`: load both existing keys and recompute/validate descriptor consistency; never create.
- `signMasterOperation(...)`: require fresh platform user verification for every authority-bearing operation.
- `deriveDeviceEnvelopeKey(...)`: use the distinct agreement key and approved HKDF context; never expose the raw ECDH secret.
- `handleIncompleteIdentity()`: enter recovery-required state; never delete one key and regenerate it automatically.

The confirmation token must be process-local, short-lived, single-use, and bound to the exact setup intent. It is not a replacement for Secure Enclave / Keystore user authentication.

## 4. Persistence and recovery

The private keys remain in their platform hardware stores. The public identity descriptor and its digest may be persisted in protected local application state, but must be re-derived from the hardware keys on every load and compared byte-for-byte. A missing descriptor can be reconstructed from an intact key pair; a missing private key cannot.

Do not persist a "master created" flag before both keys have been created and independently reloaded. If creation is interrupted after only one platform key is created, fail closed and require the explicit recovery/replacement process; do not silently delete or overwrite the surviving key.

## 5. Acceptance tests

- Fresh setup creates two distinct keys with the correct roles, algorithms, SPKI encoding, immutable IDs, and matching cross-platform digest.
- Repeated setup does not replace either key and returns the same public identity.
- Loading an absent identity never creates keys.
- A one-key/partial identity is rejected and never auto-repaired.
- Creation cannot run without a valid one-shot owner confirmation.
- Confirmation expires and cannot be replayed or used for a different setup intent.
- Signing and agreement operations require fresh local authentication and use only their respective key.
- Android StrongBox and qualified TEE assurance are reported accurately; invalid/missing TEE attestation fails closed.
- Restore/reinstall with missing hardware keys enters recovery; it never generates a replacement identity.
- No private key bytes or authentication material appear in logs, files, IPC, or exported descriptors.

## 6. Explicit exclusions

This phase does not enrol additional devices, issue device certificates, approve permissions, rotate the master, initialise recovery material, or provision production trust roots. Those are later Phase 3 steps and require their own owner-authorised ceremonies.


## 7. 2026-11-29 implementation progress

Android now exposes an owner-start setup action in the companion Activity and
a library `OwnerMasterIdentitySetupCoordinator`. The positive owner action
issues a process-local 256-bit random token bound to
`SENTRYIQ-MASTER-IDENTITY-SETUP-V1`; the token expires after 60 seconds and
is consumed once before any storage or key-generation operation. Creation
additionally requires app-supplied durable `NEVER_INITIALIZED` continuity,
no protected trust-state material, and an exactly absent two-key Keystore
identity. Complete identities are only loaded/displayed; incomplete identities
enter recovery. The UI displays separate SPKI SHA-256 fingerprints, key IDs,
actual assurance tier and keyset digest.

The current registered Android application provider intentionally returns
nil configuration and `UNKNOWN` continuity. Therefore the default companion
build cannot create keys. This is intentional until the owner supplies and
reviews the registry pins, owner ID, TEE policy and durable continuity source.

iOS has a library `OwnerMasterIdentitySetupCoordinator` with an equivalent
single-use, 60-second, process-local confirmation token. It requires
`neverInitialized` continuity and a protected trust-state presence check
before calling the Secure Enclave key-creation primitive. Tests cover unknown
and previously initialized continuity, expiry and replay. The repository has
no consuming iOS app target, so the native owner confirmation UI and durable
continuity provider remain app-integration work.

Android implementation/tests:
`886199214e3084ebbcf35ae242b45414121fd2ac`,
`b2870d8f574a158546d516ba321c6bd80cfb9b60`,
`c5b78db836050381b19302f85d72f26cbbc33590`,
`1a612139f066c5fea2de03d2da15ab6130244b89`,
`689ba27408ef45a8cb968c3764c8432114983c9a`,
`5ba4aa67977bff4172fac4cba74ca83e26addfbf`,
`f4db7fd452088345c68a68f9be351c488a1356ba`,
`842947f03cda5fda58d2cd743e025194e7b9407b`.

iOS implementation/tests:
`955ded0c46233ad677cefff8197342227e985d61`,
`7bbeacc836a5f954b50bd69592d0c650eee37e37`,
`125b810d7136a41cb180b24528bbb4de10beec55`,
`a7b5c7517218a19daef3ffa7427c87eb9ebfcc96`,
`bcaf5c7af9aecf77578a5d81398b2acf650e8749`,
`96056b42c46f49f725aaa857148681f8f1299330`.

At code head `842947f03cda5fda58d2cd743e025194e7b9407b`, PHP syntax/integration,
PHP JCS, release manifest, PHP 8.1–8.5 bootstrap security, PHP 8.1–8.5 legacy
integrity and gallery security passed. Android, iOS and Native TUF CI were
still running; no native test pass is claimed until completion.


## 8. Interrupted creation and recovery marker implementation

The native stores now persist an in-progress marker before generating the first
master key. This marker is not a "master identity created" flag; it represents
an unfinished ceremony and is removed only after both keys have been
independently reloaded and qualified.

Android stores the marker as a separate Android Keystore HMAC key alias. It
preserves any signing/agreement alias on failure; the previous cleanup that
deleted surviving aliases was removed. If the marker exists, lifecycle status
is incomplete and load/sign/ECDH operations are blocked. The marker is removed
only after both entries are reloaded, the hardware assurance tier is checked,
and the configured TEE policy (where applicable) accepts the attestation.

iOS stores a ThisDeviceOnly Keychain marker before creating Secure Enclave
keys. The marker remains on any failure or process interruption. Lifecycle
status, load, signing and key agreement remain blocked while it exists. It is
removed only after the archive is persisted and both Secure Enclave key
references have been independently reloaded. There is no automatic cleanup or
regeneration after interruption.

Commits: Android `f2e9d8c021d65074244c15a5f8f0d2e6fc624485`; iOS
`b7afe2cf5e7b059a868d00243a2fdeef6e0d13ac`.

This fail-closed marker design still requires physical-device interruption
tests and an explicit recovery/replacement procedure. No hardware identity was
generated during implementation.


## 9. 2026-12-02 native CI verification checkpoint

Code head: `e8004b1ae3fb0015a0c2493434a346d2beed96a9`.

- Android Master Adapter workflow run `46842486426`, job `143326338176`: passed. Shared Rust ABI libraries, Android adapter, companion app, unit tests, emulator setup, and `:master:connectedDebugAndroidTest` all completed successfully. The connected instrumentation suite reports 20 tests completed and a successful Gradle build. The Android lifecycle instrumentation source was compiled into the test APK; the available job log reports aggregate test count rather than per-method names.
- iOS Master Core workflow run `46842486423`, job `143326336987`: passed. Shared Rust XCFramework, core build, UIKit simulator compilation, and companion test suite passed; XCTest reports 67 tests with 0 failures.
- Additional passing workflows on the same SHA: Gallery Security `46842486276`, Release Manifest `46842486244`, PHP JCS `46842486408`, Legacy Integrity `46842486202`, Phase 3.1 Bootstrap Security `46842486404`, PHP Syntax `46842486316`, and Native TUF Core `46842486681`.
- Android test correction: `20ed45e` supplies a valid EC peer key so the interrupted-setup test reaches the intended incomplete-keyset guard rather than failing during peer-key parsing.
- iOS test correction: `e8004b1` preserves the trusted owner/anchor in the fixture while substituting only the bundle owner, exercising the intended owner-binding rejection.

These hosted CI results do not replace physical-device interruption/recovery tests or establish actual StrongBox/TEE/Secure Enclave hardware qualification. No production identity or trust material was generated. Phase 3.2 remains in progress pending the remaining lifecycle matrix and device-level qualification. Phase 3.3 pairing must not begin until Phase 3.2 acceptance gates are closed.


## 10. 2026-12-02 iOS interrupted-marker operation coverage

Commit `9ea9d44ce8a049c359362e7f5c3b7da036774578` extends the interrupted
Secure Enclave setup-marker test. In addition to asserting incomplete lifecycle
status and rejection by `loadExisting()`, the test now asserts that `sign()`
and `deriveKey()` reject with `incompleteKeyArchive` while the marker exists.
The key-agreement call uses empty peer-key bytes so the expected marker error
demonstrates that the marker check precedes peer-key parsing. The test does not
create Secure Enclave keys.

CI at this commit (2026-12-02):
- iOS Master Core run `46851193057`: in progress when this note was written;
  the new test is not yet considered verified.
- Android Master Adapter run `46851193291`: failed because Maven Central
  returned HTTP 429 resolving `org.jetbrains.kotlinx:kotlinx-coroutines-android:1.6.4`
  for the companion app. The shared Rust Android ABI build and Android master
  adapter build succeeded, but the companion app build failed before Android
  unit tests or emulator instrumentation could run. This is an external
  dependency-resolution failure; it is not a passing Android test run and
  must be rerun.
- Native TUF Core `46851193019`, PHP JCS `46851193041`, Phase 3.1 Bootstrap
  Security `46851193012`, Legacy Integrity `46851193273`, PHP Syntax
  `46851193058`, Gallery Security `46851193271`, and Release Manifest
  `46851193389`: passed.

The marker's fail-closed operation coverage is now explicitly represented in
both platform test suites, but the new iOS assertions and a fresh Android
emulator run remain pending CI verification. Physical-device Secure Enclave
and StrongBox/TEE qualification remains separate and outstanding.


## 11. 2026-12-02 latest-head native CI completion

Branch head: `4b259b53ecc6a22f61962545f20ac1874821856d`.

- Android Master Adapter run `46853385109`, attempt 2, job `143364164055`: passed. The workflow built shared Rust Android ABI libraries, the Android master adapter and companion application; `:master:testDebugUnitTest` passed; the emulator was created and booted; and `:master:connectedDebugAndroidTest` completed with Gradle reporting `BUILD SUCCESSFUL`. The available job summary does not provide a reliable individual test count or per-method results, so this record does not claim a specific lifecycle test method passed.
- iOS Master Core run `46853385673`, job `143363815061`: passed. Shared Rust TUF XCFramework, iOS core, UIKit simulator compilation and XCTest all passed. XCTest reported 71 tests, 0 failures and 1 skipped.
- The skipped iOS test was `testInterruptedSecureEnclaveSetupMarkerRequiresRecovery`. The simulator could not create the passcode-bound ThisDeviceOnly Keychain marker (OSStatus `-34018`). Therefore the test's marker-presence assertions for lifecycle, load, signing and key agreement have not been executed successfully on this simulator; physical-device verification remains required.
- Other passing workflows on this branch head: Native TUF Core `46853385397`, Gallery Security `46853385537`, Release Manifest `46853385685`, PHP JCS Candidate Qualification `46853386309`, Legacy Integrity `46853385521`, Phase 3.1 Bootstrap Security `46853385840`, and PHP Syntax `46853385921`.

This successful Android run is the retry after the earlier Maven Central HTTP 429 dependency-resolution failure on code commit `9ea9d44`. The earlier iOS run on that code commit was cancelled after the branch advanced; neither earlier run is used as verification for this checkpoint.

The result verifies hosted CI builds and tests only. It does not establish physical Secure Enclave/StrongBox behaviour, interrupted key-generation recovery on retail devices, durable continuity-provider integration, owner configuration or production provisioning. Phase 3.2 remains in progress; Phase 3.3 pairing must not begin until its lifecycle acceptance gates and device-level qualification are closed.


## 12. 2026-12-02 latest-head native CI and hardware-test boundary

Code head: `0e648f43ee6cd6cff5ed6d02c1c07243a513a59a`.

- Android Master Adapter run `46866313915`, job `143408520707`: passed. Shared Rust Android ABI libraries, master adapter, companion app, unit tests, emulator creation/boot and connected instrumentation all completed successfully. The instrumentation log reports 25 tests started and explicitly skips `completeHardwareKeysetSurvivesStoreReconstructionAndCreationIsIdempotent` because `KeyguardManager.isDeviceSecure` is false on the hosted emulator. The Gradle build completed successfully. The test's real hardware key creation/reconstruction/coordinator path is therefore compiled but not executed in hosted CI.
- iOS Master Core run `46866313791`, job `143408521241`: passed. Shared Rust XCFramework, iOS core build, UIKit simulator compilation and XCTest completed successfully. XCTest reports 71 tests, 0 failures and 1 skipped.
- The skipped iOS test is `testInterruptedSecureEnclaveSetupMarkerRequiresRecovery`; the simulator Keychain returned OSStatus `-34018` when asked to create the passcode-bound ThisDeviceOnly marker. The marker's lifecycle/load/sign/derive assertions were not executed in this simulator and remain a physical-device qualification item.
- The seven other passing workflows on this exact head are Release Manifest `46866313809`, PHP JCS Candidate Qualification `46866314081`, Phase 3.1 Bootstrap Security `46866313918`, PHP Syntax `46866313826`, Legacy Integrity `46866314084`, Gallery Security `46866313788`, and Native TUF Core `46866314083`.

The Android secure-lock-screen preflight corrects the prior emulator failure without weakening production behavior: the test skips when the emulator cannot satisfy the platform prerequisite. This CI checkpoint is a hosted build/test pass only. It does not qualify Secure Enclave, StrongBox/TEE attestation, passcode-bound Keychain marker behavior, interrupted key creation recovery, or real-device restart persistence.

Next: add isolated iOS complete-keyset reconstruction and coordinator duplicate-creation coverage; keep device-dependent tests guarded and arrange physical-device execution. Phase 3.2 remains in progress. Phase 3.3 pairing remains gated on lifecycle acceptance and device qualification. No production identity or trust material was created.


## 13. 2026-12-02 deterministic iOS keyset lifecycle gate and native CI

Commit: `22684e6b015e4eda7fe1d9045dcde8e22dc59d2f`.

The iOS coordinator's pre-creation decision now passes through the internal
pure function `validateKeysetStatusBeforeCreation(_:) `. The production
creation path and unit tests share this exact gate:

- `.absent` permits the coordinator to continue to key creation;
- `.complete` throws `identityAlreadyExists` and cannot be treated as first run;
- `.incomplete` throws `identityIncompleteOrRecoveryRequired` and requires recovery,
  never regeneration.

The following XCTest cases passed:

- `testAbsentMasterIdentityPassesTheLifecycleGate`
- `testCompleteMasterIdentityCannotBeTreatedAsFirstRun`
- `testIncompleteMasterIdentityRequiresRecoveryInsteadOfRegeneration`

No Secure Enclave key generation is needed by these pure gate tests.

### CI evidence on this exact commit

- iOS Master Core run `46871213979`, job `143425577802`: passed. Shared Rust
  XCFramework, iOS core, UIKit simulator compilation and XCTest passed. XCTest
  reported 74 tests, 0 failures and 1 skipped; all three lifecycle-gate tests
  above passed. `testInterruptedSecureEnclaveSetupMarkerRequiresRecovery` was
  skipped because simulator Keychain could not create the passcode-bound
  ThisDeviceOnly marker (OSStatus `-34018`).
- Android Master Adapter run `46871214015`, job `143425610306`: passed.
  Shared Rust Android ABI libraries, master adapter, companion app, unit
  tests, emulator setup/boot and connected instrumentation passed. The suite
  started 25 tests; `completeHardwareKeysetSurvivesStoreReconstructionAndCreationIsIdempotent`
  was skipped because the hosted emulator has no secure lock screen. Gradle
  reported `BUILD SUCCESSFUL`.
- Other passing workflows on this exact SHA: Gallery Security
  `46871213967`, Native TUF Core `46871213996`, Phase 3.1 Bootstrap Security
  `46871213994`, Legacy Integrity `46871214014`, Release Manifest
  `46871214067`, PHP Syntax `46871214189`, and PHP JCS Candidate
  Qualification `46871214283`.

### Qualification boundary and remaining gates

These results establish hosted build/test success and deterministic iOS
lifecycle-gate behavior. They do not establish physical Secure Enclave,
StrongBox/TEE attestation, passcode-bound Keychain marker behavior, interrupted
creation recovery on retail hardware, durable continuity-provider integration,
or production provisioning. Android's default app provider remains
unprovisioned (nil configuration and UNKNOWN continuity); there is no iOS
consuming-app target. The skipped device-dependent tests remain explicit
qualification items. No production identity, keys or trust material were
generated. Phase 3.2 remains in progress and Phase 3.3 remains gated on Phase
3.2 acceptance.


## 14. 2026-12-02 Android deterministic keyset lifecycle gate (CI pending)

Commit: `fab35e2415ab8065954fbcb2ac986737682d589b`.

The Android coordinator now routes its production pre-creation decision
through the internal pure `validateKeysetStatusBeforeCreation` gate:

- `ABSENT` permits first-run creation to continue;
- `COMPLETE` is rejected as an already-existing identity;
- `INCOMPLETE` is rejected and requires recovery, never regeneration.

The following unit tests were added without generating Android Keystore keys:

- `absentKeysetPassesFirstRunCreationGate`
- `completeKeysetIsRejectedByFirstRunCreationGate`
- `incompleteKeysetRequiresRecoveryAndIsRejectedByFirstRunGate`

**Verification status:** no GitHub Actions run/check was visible yet for this
commit when this note was written. The source and tests are therefore pending
CI verification, not a test pass. Hosted CI still cannot qualify physical
StrongBox/TEE or Secure Enclave behavior. Phase 3.2 remains in progress.


### Follow-up test consistency fix

Commit `fab35e2415ab8065954fbcb2ac986737682d589b` updates the existing
complete-keyset instrumentation assertion to match the more precise
`already exists` coordinator error emitted by the new gate. This was found in
the post-change test audit and corrected before CI verification. The combined
Android lifecycle change is still pending CI.


## 15. 2026-12-02 Android deterministic keyset lifecycle gate (CI pending)

Android commit `fab35e2415ab8065954fbcb2ac986737682d589b` routes the
coordinator's production pre-creation decision through the internal pure
`validateKeysetStatusBeforeCreation` gate, shared by production and unit tests:

- `ABSENT` permits first-run creation to continue;
- `COMPLETE` is rejected as an already-existing identity;
- `INCOMPLETE` is rejected and requires recovery, never regeneration.

Added unit tests (no Android Keystore keys are generated):

- `absentKeysetPassesFirstRunCreationGate`
- `completeKeysetIsRejectedByFirstRunCreationGate`
- `incompleteKeysetRequiresRecoveryAndIsRejectedByFirstRunGate`

The follow-up commit `fab35e2415ab8065954fbcb2ac986737682d589b` also aligns
the existing complete-keyset instrumentation assertion with the coordinator's
more precise `already exists` error. These Android changes are present in the
current branch head `6f04c17ab13f5f7c5c51dbae37d49eb768d4026d`, but no Actions
run for that Android code commit was visible at this checkpoint. The new
Android gate tests are therefore implementation-complete but CI-pending.

The iOS gate on commit `22684e6b015e4eda7fe1d9045dcde8e22dc59d2f` is verified:
iOS Master Core run `46871213979`, job `143425577802`, passed with 74 tests,
0 failures and 1 simulator-only skip. All three iOS absent/complete/incomplete
gate tests passed. The interrupted Secure Enclave marker test was skipped
because simulator Keychain could not create the passcode-bound ThisDeviceOnly
marker (OSStatus `-34018`). Android Master Adapter run `46871214015`, job
`143425610306`, passed on that same head; the hardware-keyset instrumentation
test was skipped because the hosted emulator had no secure lock screen.

Neither hosted workflow establishes physical Secure Enclave, StrongBox/TEE
attestation, passcode-bound Keychain marker behavior, interrupted-creation
recovery on retail hardware, durable identity continuity, or production
provisioning. Phase 3.2 remains in progress; Phase 3.3 remains gated on Phase
3.2 acceptance.


## 16. 2026-12-02 Android deterministic lifecycle-gate CI verification

Latest documented branch head: `3af0fe03b83b2facec326ed9a209c33f19fc3ac9`.

- Android Master Adapter run `46926796751`, job `143623805923`: passed. The job ran the Gradle task `:master:testDebugUnitTest` successfully, including the coordinator unit-test source containing:
  - `absentKeysetPassesFirstRunCreationGate`
  - `completeKeysetIsRejectedByFirstRunCreationGate`
  - `incompleteKeysetRequiresRecoveryAndIsRejectedByFirstRunGate`
- Android app/adapter builds and connected instrumentation completed successfully. The hardware-keyset instrumentation test `completeHardwareKeysetSurvivesStoreReconstructionAndCreationIsIdempotent` was skipped because the hosted emulator has no secure lock screen. This is not hardware qualification.
- iOS Master Core run `46926796680`, job `143623812112`: passed; XCTest reported 74 tests, 0 failures and 1 simulator-only skip. The skipped passcode-bound Keychain marker test returned OSStatus `-34018`. The three iOS pure absent/complete/incomplete lifecycle-gate tests passed.
- All 18 PR check runs on this head completed successfully, including native Android/iOS, TUF, bootstrap security, release manifest, gallery security, PHP syntax/JCS and legacy integrity checks.

The Android gate implementation is now CI-verified; the earlier CI-pending note in section 14 is superseded by this section. These hosted results do not establish physical Secure Enclave, StrongBox/TEE attestation, passcode-bound Keychain marker behavior, interrupted key-creation recovery on retail devices, durable continuity-provider integration or production provisioning. Phase 3.2 remains in progress and Phase 3.3 remains gated on Phase 3.2 acceptance.


## 17. 2026-12-02 iOS coordinator-path lifecycle tests (CI pending)

Commits `9174320733ef78d2cb1d83e3eab58d7597a6a861` and
`547195d0377687f4f404bb3557aed651d9cb0df6` introduce an internal
`OwnerMasterIdentityKeyStore` protocol implemented by
`SecureEnclaveMasterKeyStore`, plus an internal test initializer. The existing
public initializer signature remains unchanged. The isolated fake store allows
tests to exercise `createAfterOwnerConfirmation` without creating hardware keys:

- Complete status: coordinator throws `identityAlreadyExists`; create count is 0.
- Incomplete status: coordinator throws recovery-required; create count is 0.
- Absent status: token, continuity and protected-trust-state gates pass, then
  the fake creation method is reached exactly once and throws its sentinel error.

The tests are present in the current code head
`547195d0377687f4f404bb3557aed651d9cb0df6`. At the time of this update,
GitHub reports zero check runs and zero status contexts for that exact head.
Earlier successful iOS CI only covers the prior pure lifecycle-gate tests; it
does not verify this coordinator-path test seam. Treat these tests as
implemented but CI-pending. Static inspection confirms the production Secure
Enclave store's methods accept the optional LAContext parameter adapted by the
protocol implementation; this is not a substitute for compiler/test execution.

The Android companion's current application path still requires an app-owned
runtime configuration and a durable `NEVER_INITIALIZED` continuity provider;
the default app deliberately lacks these inputs and fails closed. No iOS
consuming-app target or durable continuity provider is present. Owner-specific
pins, TEE policy, retail-device Secure Enclave/StrongBox qualification and
interrupted-creation recovery on actual devices remain open. Phase 3.2 remains
in progress; do not begin Phase 3.3 until its acceptance gates are met.


## 18. Protected trust-state gate exercised through the iOS coordinator (CI verified)

Commit `d6e75c6a322462ad11c23461c9bb12964fdaaa8a`, corrected by
`2628dda5ca1af30df315409506ae333e662198e4`, adds
`testCoordinatorDoesNotCreateWhenProtectedTrustMaterialAlreadyExists`.
The test writes corrupt-but-present protected Keychain material under an
isolated service, supplies an absent fake keyset and valid first-run continuity,
then calls `createAfterOwnerConfirmation`. It expects
`trustStateAlreadyExists` and verifies the fake key store's create count stays
zero. This checks the actual coordinator ordering: existing protected trust
material blocks key generation even when the stored payload is corrupt. The
fake key store means no Secure Enclave keys are generated.

The tests above are included in PR head
`e7b738f873afde6fc050526fb5aa5604450ca952`. GitHub Actions iOS Master Core
run [46935827398](https://github.com/Double-IQ/SentryIQ/actions/runs/46935827398)
passed on 2026-12-02: Rust XCFramework build, Swift package build, UIKit
simulator-target compile and 78 XCTest cases completed with 0 failures and 1
platform-dependent skip. Android Master Adapter run
[46935827302](https://github.com/Double-IQ/SentryIQ/actions/runs/46935827302)
and Native TUF Core run
[46935827229](https://github.com/Double-IQ/SentryIQ/actions/runs/46935827229)
also passed; all 18 PR checks on this head succeeded.

This confirms hosted CI compilation and tests only. It does not qualify actual
Secure Enclave/StrongBox hardware, durable app-owned continuity providers,
owner-supplied production pins/TEE policy, or real-device interrupted-creation
recovery. Phase 3.2 remains in progress; do not begin Phase 3.3 until its
remaining acceptance gates are met.


## 19. 2026-12-02 Android coordinator-path lifecycle tests (CI pending)

Code commit `a10ba3a11d253e5813a454eb0b7753d4cfb6871a` adds an internal
`OwnerMasterIdentityKeyStore` adapter seam to the Android
`OwnerMasterIdentitySetupCoordinator`, preserving its public constructor and
creation method. The coordinator's production creation path is exercised by
JVM tests with a fake key store and injected trust-material presence check:

- `coordinatorRejectsCompleteKeysetBeforeCreation` and
  `coordinatorRejectsIncompleteKeysetBeforeCreation` assert zero creation calls;
- `coordinatorRejectsUnknownContinuityBeforeTrustOrKeyStoreAccess` proves
  UNKNOWN continuity short-circuits before querying trust storage;
- `coordinatorRejectsExistingTrustMaterialBeforeKeyGeneration` proves the
  presence gate prevents creation;
- `coordinatorReachesCreationOnlyAfterAllFirstRunGatesPass` proves only the
  absent + NEVER_INITIALIZED + no-trust-material path reaches creation, exactly
  once. The fake throws at that boundary; no hardware keys are generated.

The same Android test class also covers single-use confirmation, the 60-second
expiry boundary, and intent/expiry rebinding. Source and test blob SHAs are
`23dd4d5d54fe770acc5edace9591221c7f0ee910` and
`27317e8a84a0fad7fe9aca33d702dcaa10c389ae`, respectively. No PR workflow run
was returned for the exact code commit during this audit; these new tests are
implemented but CI-pending. Do not infer success from earlier CI on a different
code SHA.

This complements the iOS coordinator tests recorded in Sections 17–18, which
exercise actual isolated Keychain presence including corrupt bytes. Android's
new test seam injects the presence predicate rather than constructing corrupt
Android Keystore trust-state bytes; this is coordinator ordering coverage, not
an end-to-end protected-store corruption test. Physical marker interruption,
operation blocking and key-store recovery still require hardware-capable device
execution. Durable consuming-app continuity providers, owner-supplied pins and
TEE policy, and independent owner/security acceptance remain outstanding.

Phase 3.2 remains in progress. Phase 3.3 pairing must not begin until all
lifecycle and device qualification gates are closed.


Audit clarification: Android instrumentation also exercises malformed bytes in an isolated ProtectedTrustStateStore path (`anyExistingOrCorruptTrustStatePathBlocksFirstRun` and `corruptTrustStateBlocksFirstRunBeforeKeyGeneration`); this complements the coordinator JVM seam and is not hardware qualification.


## 20. 2026-12-02 Android coordinator-path tests — hosted CI verified

Android coordinator-path test implementation commit `a10ba3a11d253e5813a454eb0b7753d4cfb6871a` is an ancestor of PR head `579d3304aac81d4268c318fcfa760d0bb97d2cd5`. GitHub Actions checked out merge commit `76eb65cc1a0d4c0da7fabe80dbdf2764777d37b3` and all nine tracked workflows passed. Android Master Adapter run `46942256649`, job `143680047591`, completed the Android adapter/app builds, Gradle `:master:testDebugUnitTest`, emulator boot and native TUF FFI instrumentation successfully. The unit-test task and overall job completed successfully. The available log does not print individual coordinator test names, so this is recorded at task level rather than as independently log-confirmed test-by-test evidence.

The run also passed iOS Master Core `46942256778`, Native TUF Core `46942256788`, Phase 3.1 Bootstrap Security `46942256765`, PHP JCS Candidate Qualification `46942256807`, Legacy Integrity `46942256769`, Release Manifest `46942256665`, PHP Syntax `46942256723`, and Gallery Security `46942256759`.

This hosted CI result verifies the Android coordinator-path implementation on the PR merge tree; it is not a standalone workflow run on the isolated `a10ba3a...` commit. It does not establish physical Secure Enclave/StrongBox/TEE behavior or interrupted-creation recovery on retail hardware. Durable continuity providers, owner-supplied configuration, app integration and independent acceptance remain open. Phase 3.2 remains in progress; Phase 3.3 remains gated.


## 21. 2026-12-02 latest lifecycle update — all hosted PR checks green

The latest marker-recovery test update is commit
`d6b2fc06db65718da32fc229bb8a67656cf4d153`. In
`testInterruptedSecureEnclaveSetupMarkerRequiresRecovery`, the test now
asserts that `createInitialMasterKeyset()` is rejected while the interrupted
setup marker exists and that `lifecycleKeysetStatus()` remains incomplete
after the rejected retry. This guards against a retry accidentally clearing
the recovery marker.

GitHub reports all 18 PR checks completed successfully on this exact head.
The iOS Master Core run `46950107640` and Android Master Core run
`46950107586` both concluded success, as did Native TUF Core, PHP lint/JCS,
bootstrap security across PHP 8.1–8.5, legacy integrity, release manifest and
gallery security. This supersedes the CI-pending notes for the latest code
head. The Android coordinator-path suite is additionally verified on the PR
merge tree containing its implementation commit as detailed in Section 20.

**Important qualification:** the hosted iOS simulator can skip the
passcode-bound Keychain marker test when Keychain returns OSStatus `-34018`.
The workflow's success must not be represented as proof that this specific
test ran on simulator or that Secure Enclave marker behavior has been
qualified on a physical device. Likewise, hosted Android CI is not physical
StrongBox/TEE qualification.

Phase 3.2 remains in progress. Durable consuming-app continuity providers,
owner-provisioned immutable identity/pins/TEE policy, physical Secure Enclave
and StrongBox/TEE qualification, retail-device interrupted-creation recovery,
app integration and independent owner/security acceptance remain open. Do
not begin Phase 3.3 until Phase 3.2 acceptance is complete.


## 22. 2026-12-03 native lifecycle CI — latest branch head verified

Exact branch commit: `35cbd7f631e0c3592df7fe5c20603b9771661f2c`.

All 18 GitHub PR check runs on this exact commit completed successfully (18 success, 0 failure, 0 pending). Android Master Core run `47095390515`, job `144214872606`, passed: shared Rust Android ABI libraries, Android master adapter, companion application, and unit tests all built/passed; emulator instrumentation completed successfully. The instrumentation log reports 26 tests finished (25 initially announced); the hardware-dependent `completeHardwareKeysetSurvivesStoreReconstructionAndCreationIsIdempotent` test was skipped because the hosted emulator cannot satisfy its secure-lock-screen/hardware prerequisite. This is emulator CI, not physical StrongBox/TEE qualification.

iOS Master Core run `47095390526`, job `144214872457`, passed: shared Rust XCFramework, iOS master core, UIKit simulator compilation, and XCTest. XCTest reports 78 tests, 0 failures, and 1 skip. The skipped test is `testInterruptedSecureEnclaveSetupMarkerRequiresRecovery`; the simulator Keychain could not create the passcode-bound test marker (OSStatus `-34018`). Consequently the marker-interruption assertions are present but were not executed in this simulator run.

The remaining 16 checks also passed: Native TUF Core, bootstrap security for PHP 8.1–8.5, PHP syntax, release manifest, legacy integrity for PHP 8.1–8.5, PHP JCS candidate conformance, and gallery security. This supersedes the earlier CI-pending and earlier-head checkpoints above.

**Disposition unchanged:** hosted CI confirms compilation and the tests that actually ran; it does not qualify Secure Enclave, StrongBox/TEE, real-device interruption/recovery, or consuming-app durable identity continuity. The Android default configuration remains fail-closed and no iOS consuming-app target exists. Owner-provisioned identity/pins/TEE policy, physical-device qualification, recovery procedure validation, app integration, and independent owner/security acceptance remain open. Phase 3.2 is not accepted; Phase 3.3 remains gated.


## 23. 2026-12-04 Android interrupted-marker persistence regression

The Android instrumentation test now checks the interrupted setup marker after a rejected creation retry, reconstructs a new AndroidKeystoreMasterKeyStore instance using the same alias prefix, and verifies that lifecycle status remains incomplete and the marker remains present. It also asserts that neither signing nor key-agreement aliases were created, then retries through the reconstructed instance and verifies the marker remains. This mirrors the iOS test's post-retry recovery-state assertion and closes a repository-verifiable test-coverage gap. CI verification is pending for the commit containing this test. The test uses an isolated test alias and does not generate master keys or alter production state.


## 24. 2026-12-05 process-wide lifecycle serialization and exact-head CI

Android lifecycle operations now share a class-level process lock across all
AndroidKeystoreMasterKeyStore instances. Keyset inspection, loading, creation,
signing preparation/completion, and ECDH are serialized against the durable
setup-marker transition. The signing completion boundary also rechecks the
marker immediately before signing, so an operation prepared before an
interrupted setup cannot complete after the marker appears. iOS uses its
process-wide NSLock across the corresponding Secure Enclave lifecycle and
cryptographic operations.

Exact branch commit: `87193a64b17c9fb87368e614c65f097af9d125e7`. All 18 GitHub PR
checks completed successfully (18 success, zero failures, zero pending).
Android Master Core run `47483636625` and iOS Master Core run `47483636572`
both passed. Android's connected instrumentation workflow completed, but the
hardware-dependent `completeHardwareKeysetSurvivesStoreReconstructionAndCreationIsIdempotent`
test was skipped because the hosted emulator lacks the secure-lock-screen /
hardware prerequisite. The iOS interrupted Secure Enclave marker test remains
subject to the previously documented simulator Keychain limitation (OSStatus
`-34018`). These results verify hosted compilation and tests that actually
ran; they do not establish physical Secure Enclave or StrongBox/TEE assurance.

This supersedes the pending-verification status in Section 23. Phase 3.2
remains in progress and Phase 3.3 remains gated. Durable app-owned identity
continuity, owner-provisioned identity and attestation policy, physical-device
qualification, retail-device interruption/recovery validation, consuming-app
integration, and independent owner/security acceptance remain outstanding.


## 25. Server continuity implementation progress

The server-side first-use lifecycle is now implemented as a separate service and endpoint. See `phase-3-2-identity-continuity-protocol.md` Section 10 for the concrete files and contract. The new PHP CI test covers the lifecycle transitions and competing reservation requests; PHP Syntax Check passed at `48e414611806cd6eab06f92dd5ac9231373d7a7a`.

This implementation does not by itself authorize production setup. The runtime signer and activation-proof/platform-attestation callbacks remain intentionally unprovisioned, native clients do not yet verify/consume the signed response, and physical hardware qualification is outstanding. No first-use state is created until a trusted operator runs the CLI provisioning command against the configured account-to-owner resolver.
