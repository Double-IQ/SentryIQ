# Phase 3.1 — Native authenticated-session bridge integration

**Status (updated 2026-12-02):** Android companion WebView shell has server-authoritative authenticated/locked state detection, named-cookie synchronization, an explicit CSRF-protected vault-lock action, session-expiry handling, and a separate **Start owner bootstrap** action. That action invokes the Android flow controller, which composes authenticated snapshot retrieval, pinned registry/TUF verification, explicit release-root selection, owner fingerprint approval, challenge-bound proof submission, and protected trust-state persistence. It remains fail-closed because the default application runtime provider supplies no production trust configuration and identity continuity remains `UNKNOWN`; no production bootstrap can proceed until the consuming application supplies independently provisioned values and durable continuity evidence. iOS has library-level bootstrap orchestration and UIKit approval components, but no consuming-app WebView lifecycle entrypoint. Android now uses its CSRF-protected lock action as full sign-out: the server clears session data, expires the PHP session cookie and destroys the PHP session, while the Activity clears the separate native cookie jar. The combined transition still needs regression and physical-device verification. iOS consuming-app integration, physical-device hardware qualification, HelioHost private-runtime qualification, and independent review remain open. Phase 3.1 is therefore not accepted.
**Scope:** Transfer the current authenticated SentryIQ web session to the native bootstrap HTTP client without exposing the PHP session cookie to JavaScript.

## Server-side session-cookie identifier

The authenticated web UI exposes the active PHP cookie name in a non-secret HTML metadata field:

`<meta name="sentryiq-session-cookie-name" content="...">`

The value is produced from `session_name()` after the PHP security bootstrap has configured and started the session. The cookie name is not a credential; the cookie value remains HttpOnly and is never placed in HTML or JavaScript.

Native app configuration must read this field from the loaded same-origin SentryIQ page. It must not assume `PHPSESSID`, since a host may configure a different session name.

## Server-authoritative vault-state signal

The main vault page now renders a second non-secret metadata field,
`sentryiq-vault-auth-state`, from the server-side `$vault_authenticated`
decision made after the PHP session and vault have been checked. Its value is
exactly `authenticated` or `locked`. It contains no session credential and is
not derived from client-side state.

The Android WebView reads this field only after a same-origin page load. It
synchronizes the configured session cookie only when the server-rendered state
is `authenticated`; when the page reports `locked`, it clears the native copy
of the named cookie. This gives the bridge a concrete login-success/lock
transition based on the server response rather than guessing from navigation
URLs or accepting an untrusted JavaScript message. The companion action is labelled **Lock & sign out**. It clears the in-memory native cookie and submits the same-origin CSRF-protected web lock action; the server then clears `$_SESSION`, expires the PHP session cookie, and destroys the PHP session. A native-cookie clear alone is not treated as successful server sign-out.

## Android bridge

`OwnerBootstrapHttpClient.synchronizeAuthenticatedSessionCookie(...)`:

- requires an HTTPS origin and a valid configured cookie name;
- confirms that the current WebView URL is same-origin with the configured origin;
- reads cookies for the bootstrap endpoint and selects only the exact configured session-cookie name;
- rejects missing, duplicate, or unsafe session-cookie values;
- transfers that one cookie into a native `java.net.CookieManager` with Secure and HttpOnly attributes; the web session cookie remains `SameSite=Strict` at the PHP/WebView boundary, while SameSite is not a property enforced by Java's native HTTP cookie jar;
- never copies unrelated WebView cookies.

The native app must call this bridge after the web login succeeds and before creating/sending bootstrap requests. Keep the native cookie jar in memory for the authenticated session and call `OwnerBootstrapHttpClient.clearNativeSessionCookie(origin, sessionCookieName, nativeCookieJar)` when the vault locks, on logout, session-expiry, WebView teardown, and authentication failure. This removes only the configured cookie and leaves unrelated cookies untouched.

The parser has JVM regression tests for selection, missing/duplicate cookie rejection, unsafe values, and name mismatch.

## iOS bridge

`OwnerBootstrapHTTPClient.synchronizeSessionCookie(from:origin:sessionCookieName:completion:)` selects only the exact named secure, HttpOnly cookie for the HTTPS host and API path. The native caller should invoke it after WebView authentication and before bootstrap transport.

The native app must pass the exact `HTTPCookieStorage` configured on its bootstrap `URLSession` to `synchronizeSessionCookie(..., cookieStorage:)`; the default `.shared` is suitable only when the URLSession uses shared storage. This avoids copying the cookie into a store the HTTP client never reads. On lock/sign-out/session expiry/authentication failure, call `OwnerBootstrapHTTPClient.clearNativeSessionCookie(origin:sessionCookieName:cookieStorage:)` to remove only the configured native session cookie. When the user requests a server-side lock/sign-out, the consuming app must also submit the web application's CSRF-protected lock action so the PHP session is destroyed and its WebView cookie is expired. Do not equate local cookie removal with server-side sign-out. Do not log, persist, export, or place cookie values in the JavaScript bridge.

## App-level integration requirement

The repository contains an Android companion Activity with a same-origin WebView lifecycle, server-rendered authentication-state inspection, named-cookie synchronization, native-cookie clearing on lock/stop/destroy, the CSRF-protected **Lock & sign out** action, and an owner bootstrap action wired to `OwnerBootstrapFlowController`. The Android app default runtime provider remains deliberately unconfigured and returns no trust configuration with `UNKNOWN` identity continuity, so bootstrap activation remains fail-closed. iOS has library-level cookie and bootstrap components but no consuming iOS app target or WebView lifecycle entrypoint. Remaining closure work is not basic Android shell wiring; it is consuming-app production configuration and durable continuity evidence, physical-device verification of the WebView/native-cookie/server-session transition, iOS app integration when a real target exists, HelioHost private-runtime qualification, and independent review. The app-level contract remains:

1. Load the SentryIQ login page in its same-origin WebView.
2. Detect successful authentication from the trusted navigation flow (not arbitrary JavaScript messages).
3. Read the cookie-name metadata from the authenticated page.
4. Copy only the named session cookie to the native HTTP transport.
5. Perform bootstrap snapshot/challenge/approval operations through the native client.
6. Clear the native cookie jar on lock, logout, session-expiry, WebView teardown, and authentication failure.

The Android Activity now implements the Android-specific lifecycle path, but it has not yet been qualified on a physical device. Verify PHP cookie attributes, WebView cookie semantics, native HTTP cookie handling, server-side session destruction, background/foreground transitions, and authentication expiry together before Phase 3.1 can close. The iOS steps above remain a consuming-app integration contract, not implemented app behaviour.


## 2026-11-29 Android authenticated-session check

The companion now exposes a deliberate session-check action. It synchronizes only the configured session cookie into the in-memory native cookie jar and calls the authenticated bootstrap snapshot endpoint on a background executor. The snapshot response is intentionally discarded: this step establishes only that the endpoint accepts the current session and is reachable. It does not validate the signed registry anchor or TUF metadata, initiate the owner fingerprint ceremony, sign an approval, or persist trust state.

The HTTP client now preserves non-200 status codes in its typed client exception. A 401/403 clears the named native cookie and requests a fresh web sign-in; transient/network/other failures do not clear the session cookie. The native cookie jar is also cleared when the Activity locks, stops, or is destroyed. The web session itself is not mutated by the native clear operation.

Code commits: `204f6eb7775e44078430ec17e25069360ef8d1d1` and `a899c69d774779d17adb7c8f8ad55a79c1d9b5da`. Android CI has not yet compiled or tested these latest changes. End-to-end trusted bootstrap, logout event integration in the web application, iOS consuming-app integration, configured production pins/runtime, physical-device qualification, and independent security review remain open.


### Regression coverage added

The Android master unit suite now verifies that HTTP 401, 403, and 503 statuses remain distinguishable and that transport failures without an HTTP response carry no status. This supports the Activity's fail-closed rule: only explicit 401/403 responses clear the native session cookie; transient failures do not. Test change: `d846574cdb928c202436a02f5f40355c7f9f7c9f`. The test has been added but has not yet run in CI.


### Fresh authentication versus expired session

The bootstrap endpoint calls `sentryiq_require_fresh_auth()`. Its HTTP 403 response can mean either (a) no authenticated vault session, or (b) the session is still valid but its five-minute fresh-authentication window has elapsed. These cases must not be conflated: the latter requires the owner to lock and unlock the vault again, not to discard the native session cookie. The Android HTTP client now retains a bounded (4 KiB) error response body, and the Activity distinguishes the endpoint's exact fresh-authentication message from its missing-authentication message. Only HTTP 401 or an explicit missing-authentication 403 clears the named native cookie. Tests cover the status/body distinctions. Commits: `bc4675b73e3573cd1df63a178091d1d1e42861c0`, `f5af6744237f1656355d991e69ebc96fd79467b3`, `a856a9d98a3acd596ef7735c6b58ae270d77a787`. CI verification is pending.


## 2026-11-29 server-authoritative Android session-state binding

The main `index.php` page now emits the non-secret
`sentryiq-vault-auth-state` metadata from its server-side authenticated-vault
decision. The Android Activity reads that state on same-origin page completion:
it copies the named session cookie only for `authenticated`, and clears the
native cookie when the server renders `locked`. The UI action is explicitly
named "Clear native session" to avoid implying that clearing the native cookie
also logs out or locks the web vault.

Changes: `db267d5bbf718f90907b698092cb544065111e02` (server metadata) and
`def51014a423351ebec997fbb98ffb9d9e165fd6` (Android binding). This closes
server-authoritative login/locked-state detection for the Android WebView shell,
and now submits the existing CSRF-protected server lock/sign-out request as well as clearing the native cookie. It invokes the full
`bootstrap()` approval journey from the Activity, or provide an iOS consuming
app. CI compilation and regression results for these commits are pending.


## Explicit Android vault lock

The Android companion's "Lock SentryIQ vault" action now submits the web
application's existing `POST /index.php` lock operation with the page's
server-issued CSRF token and `lock_vault=1`. It first clears the native copy of
the session cookie, then asks the WebView to submit the same-origin form. The
server's existing lock handler clears the PHP session and expires its browser
cookie; the subsequent locked page state is read through the server-rendered
metadata above. A failure to submit is surfaced rather than being described as
a successful server-side sign-out.

This is a user-triggered lock, not a background logout, and does not bypass the
server's CSRF check. App stop/destruction still clears only the native cookie;
it intentionally does not silently lock the web vault.


## 2026-11-29 CI verification of session bridge and native cores

At branch head `fa8c76c9ecb7b6b8d3b2ef307d4661a1f6b5da9f`, Android Master Adapter workflow
`46236987013` passed all steps, including Android companion application build,
master unit tests, x86_64 emulator boot and native TUF FFI instrumentation
(job `141265100340`). iOS Master Core workflow `46236987025` passed the
XCFramework/core builds, UIKit approval/bootstrap simulator compilation and
iOS companion tests (job `141265104635`). Native TUF Core workflow
`46236987056` passed Rust formatting/tests, shared library build and
Kotlin/Swift binding generation.

The Activity's "Lock SentryIQ vault" action submits the web app's existing
same-origin CSRF-protected lock request. This is not a general logout
integration: the user-triggered lock path is implemented, while explicit
logout/session-expiry lifecycle handling and end-to-end native approval
orchestration remain outstanding. CI success does not replace physical-device
Secure Enclave/StrongBox qualification or private-runtime/production
acceptance.


## 2026-11-29 Android bootstrap orchestration layer

Added `OwnerBootstrapOrchestrator` to the Android master library. The start
operation calls the existing verified snapshot path (independent registry
anchor pin plus Rust TUF metadata refresh), requests a one-use server challenge,
and checks that the challenge encoding, bytes, purpose, expiry window and
bundle digest match that exact snapshot. The completion operation accepts only
a proof bound to that challenge, submits it to the server, and allows protected
trust-state persistence only after a valid receipt is returned.

The orchestration layer deliberately receives an already constructed
`ProtectedTrustStateStore`; it does not obtain or infer the owner ID or registry
signer pin from the bootstrap response. The existing
`OwnerFingerprintApprovalPrompt` remains responsible for the owner-controlled
out-of-band fingerprint comparison and per-use hardware-backed signing.

Commits: `62d5e0d0d4baf6f6421888f25c8681c6f8926145`,
`927b428de73e7bf55ff9ed01de8392a95a2583c6`, and
`d616f1591a016e1018edbc37f1269b7c0001e242`.

Regression tests cover valid challenge binding, bundle substitution, wrong
purpose, expired and overlong challenges, challenge-byte/encoding mismatch,
and malformed bundle digests. CI was triggered on
`d616f1591a016e1018edbc37f1269b7c0001e242`; Android Kotlin test/build results
are pending. This layer is not yet called by the companion Activity, because
the app has no independently provisioned runtime configuration provider for
the immutable owner ID, registry signer pin(s), and TEE attestation policy.
Production bootstrap therefore remains fail-closed. The iOS consuming-app
entrypoint and logout/session-expiry lifecycle remain outstanding.


## 2026-11-29 iOS bootstrap orchestration parity

Added `OwnerBootstrapOrchestrator.swift` to the iOS native library. It invokes
the existing signed registry-anchor and TUF-verified snapshot path, issues a
one-use challenge, and validates that the challenge's base64url bytes, purpose,
bundle digest and expiry window are bound to the exact candidate snapshot.
Completion accepts only the proof for that pending challenge and delegates
server submission and protected trust-state persistence to the existing client
method, which writes only after a valid server receipt.

Regression tests cover valid challenge binding, bundle substitution, wrong
purpose, expiry/overlong lifetime, challenge byte/encoding mismatch, and
malformed bundle digests. Commits:
`83a24f206339febba1b78d134a8cb7eba0e754a8`,
`bb05b36efd053486e18c4c9e99cbb8ebcc4a47df`, and
`07754dabfb0b7bfc9b39750195727b51963d9124`.

This remains library-level orchestration. The iOS repository target is still a
Swift package rather than a consuming application; there is no app entrypoint
to connect WKWebView login/lock/logout events, create the pinned store from
owner-controlled runtime configuration, or invoke the native approval
presenter. The new iOS build/tests are awaiting CI results.


## 2026-11-29 cross-platform approval-proof binding hardening

Both native orchestrators now reject an approval proof unless it is bound to
the exact challenge returned for the exact candidate trust bundle. The check
compares challenge bytes, bundle fingerprint, purpose and expiry before the
existing HTTP submission method is called. Added negative and positive tests
on both platforms, including challenge-byte substitution and mismatched bundle,
purpose or expiry.

Android commits:
`dcad80d2ea1d5f3b5cea6a8228b7966ef0a86b31`,
`98e2bbb7b6a6c2116d7ab548fa34e9240ab97805`.

iOS commits:
`d1248743d80364a7337c13bd3799e359951a3f38`,
`3a4323e901118c841ac708755118baed1037d88d`.

At branch head `3a4323e901118c841ac708755118baed1037d88d`, CI workflows for
Native TUF Core, PHP syntax/integration, PHP 8.1–8.5 bootstrap security,
PHP JCS qualification, release manifest, PHP 8.1–8.5 legacy integrity and
gallery security all passed. Android Master Adapter and iOS Master Core were
still running at last poll; no failure was reported, but native test results
are not yet verified.

The next safe implementation boundary is an injected runtime-configuration
provider for immutable owner identity, registry signer pins and Android TEE
attestation policy. Until a real independently provisioned provider exists,
the native bootstrap activation must remain fail-closed. The orchestration
classes are not yet invoked from the Android Activity; the iOS target remains
a library package without a consuming-app WebView lifecycle entrypoint.


## 2026-11-29 independently provisioned runtime configuration boundary

Added a validated configuration-construction boundary to both native libraries.

Android: `OwnerBootstrapRuntimeConfiguration` requires an explicit immutable
owner identifier, at least one unique registry-anchor ES256 signer pin whose
SPKI material is valid P-256, and a non-null app-supplied TEE attestation
policy. It provides factories for the protected trust store and Android
Keystore adapter. The application supplies this through
`OwnerBootstrapRuntimeConfigurationProvider`; returning null means
unprovisioned and callers must fail closed.

iOS: `OwnerBootstrapRuntimeConfiguration` applies the corresponding owner
identifier, signer uniqueness, registry-anchor role, ES256 and P-256 SPKI
checks, and constructs the protected trust store. The consuming app supplies
it through `OwnerBootstrapRuntimeConfigurationProvider`; nil means
unprovisioned. Secure Enclave is the iOS hardware-key path; no Android TEE
policy is accepted or inferred on iOS.

Android commits:
`0ecd1a92cc4ad15c543dd5170b170fd110e44e7a`,
`d6fae8585efa9e8352c68756a0def53951b2b49e`,
`709fd5ba9a68797217e08c1c3884dfd82833919e`.

iOS commits:
`a9f61e1ab1f52b202a566901d648e044c0923dcd`,
`964777037a3d75370e2e6062ee3a6c7dc4261640`.

Both platforms have regression tests for missing/invalid owner configuration,
duplicate signer IDs, wrong signer role/algorithm and malformed or non-P256
key material. CI for code head
`964777037a3d75370e2e6062ee3a6c7dc4261640`: PHP syntax, PHP 8.1–8.5
bootstrap security, PHP JCS, release manifest, PHP 8.1–8.5 legacy integrity
and gallery security passed. Android Master Adapter, iOS Master Core and
Native TUF Core were still running at last poll, with no failures reported;
native test results remain unverified.

No production configuration or provider implementation has been supplied.
These classes do not activate bootstrap. The next implementation task is a
canonical-bundle approval-context extractor so the native prompt's root details
come only from the exact verified bundle, followed by app wiring through the
provider boundary. Bootstrap remains fail-closed while providers return nil.


## 2026-11-29 approval context extraction from the verified bundle

Added matching Android and iOS `OwnerBootstrapApprovalContext` extractors.
They require the candidate's canonical bundle SHA-256 to match the signed
registry-anchor digest, bind the owner and sequence, require the verified
top-level TUF metadata set, and select exactly one requested release root from
the canonical `release_authorisation.keys` array. Only an ES256 key with the
`release-authorisation` purpose is eligible. Root fingerprints are derived
from DER SubjectPublicKeyInfo; device-keyset digests are derived from the
bundle's public master signing/agreement keys and hardware-assurance label.

The displayed provenance is derived from the verified path, not copied from an
HTTP response label. The expiry text explicitly identifies the bundle expiry;
the current bundle schema does not provide a separate expiry for each release
key. The existing fingerprint prompt still requires the owner to compare and
enter both full fingerprints from the independent out-of-band record.

Android implementation and instrumentation tests:
`2017ef4f360b113b48293aa2add1ccfe1670c8a6`,
`79a056800ac6b70b08ae1545f9935913f1af0aac`.

iOS implementation and tests:
`845b7420504122f1f266f58b73e2db7ca69641e5`,
`c1d3140aebd767c42c9e0f8452f8cdea59039212`.

The tests cover valid extraction, wrong root purpose, ambiguous duplicate key
IDs, owner mismatch and bundle-digest substitution. Android/iOS CI for the new
extractor tests is pending; do not count them as passed until their workflows
complete. A further selection step is required before Activity integration:
the current extractor accepts a caller-selected key ID and correctly rejects
ambiguous duplicate IDs, but the consuming app must enumerate available
candidate roots and let the owner select/compare the intended key rather than
silently choosing the first. Bootstrap remains inactive until that selection,
the app-owned provider and owner-controlled runtime values are available.


## 2026-11-29 explicit release-root candidate enumeration

Both native approval-context extractors now expose
`availableReleaseRootKeyIds`. The method checks the candidate against its
registry-anchor digest, owner and sequence; requires the verified top-level
TUF metadata set; validates every release-authorisation entry's unique key ID,
ES256 algorithm, purpose and P-256 public key; and returns the eligible IDs in
stable sorted order. The consuming app must present this list and let the owner
choose the intended root. It must never silently pick the first array element.

Android commits:
`3e3f0984bc978317c5716e04509ab07e262def49`,
`bdb9777699bba7296475c2081160765896295229`.

iOS commits:
`807dec277aee261ab41dad86b9f4cee194c644cf`,
`06d3bbfbef763d9e929735a044f32774740b41e1`.

Multi-root regression tests are added but native CI remains pending. The next
step is a native flow controller that composes the provider, read-only existing
master-key load, explicit root choice, fingerprint prompt and orchestrator.
Missing provider configuration or missing/incomplete master identity must stop
the flow without generating keys or accepting trust.


## 2026-11-29 native bootstrap flow composition

Android now has `OwnerBootstrapFlowController`, which composes the
application-owned runtime provider, protected trust store, read-only load of
the existing Android Keystore master identity, verified snapshot/challenge
orchestrator, explicit release-root selection, bundle-derived approval
context, fingerprint/biometric prompt, and server-receipt-gated trust
persistence. It compares the candidate bundle's master-keyset digest to the
existing device identity before presenting approval. It never creates or
repairs master keys.

The Android Activity now has a separate **Start owner bootstrap** action. It
requires the consuming Application to implement
`OwnerBootstrapRuntimeConfigurationProvider`; if no provider or no provisioned
configuration exists, it stops before fetching or accepting trust. It also
requires an authenticated same-origin session. A missing/incomplete master
identity, keyset mismatch, owner cancellation, or any verification/approval
failure leaves trust state unchanged.

Commits:
`a4dbc3b6a5e402712a0dcf3fd0ecef2bd87957c7`,
`9bb820ab95c00e6dd1d6c092e3159604d50cff94`,
`d4ecc47b573d0fa69a6e7c90ee2c9e4099f00f3d`.

iOS now has library-level `OwnerBootstrapFlowCoordinator`. The consuming app
supplies an authenticated `OwnerBootstrapHTTPClient`, runtime configuration
provider and root-selection UI. The coordinator loads existing Secure Enclave
keys only, verifies the candidate keyset digest, presents the existing
fingerprint/biometric approval UI and completes through the orchestrator.
Commit: `84e19f40c1734dcb2909e8a542d908daf3f1285a`.

This is not production activation. The Android consuming Application has not
provided independently provisioned configuration, and the repository has no
iOS consuming-app target. The Android/iOS flow code and tests are awaiting the
native CI results at head
`84e19f40c1734dcb2909e8a542d908daf3f1285a`. No platform test pass is claimed
until those jobs finish.


## Accepted trust state must match the existing master identity

A flow review identified a missing consistency check on the already-accepted
path. The pending approval path compared the candidate bundle's master-keyset
digest with the existing hardware-backed device identity, but the already
accepted path could otherwise report success without making the same
comparison.

Both platforms now derive the keyset digest from the protected accepted
bundle and compare it with the existing local keyset before returning an
accepted state. Invalid/missing bundle keyset material or any mismatch fails
closed and requires recovery; no key generation is attempted.

Android:
`64a2ab2e6b74abace29c45fae2768053a36e1431`,
`97359a46f7c2d838d6a1172c20bf1d50e404ce4a`,
`acb20737430a977a945fe911f7b488f400ee3877`.

iOS:
`c178321afce454c7193b17f5d3f4e51c6793015e`,
`6d8184a82b8c8c40519f36ecb378f694dcbd2bee`,
`7f09def887470592fa26157ce924edb5c3885667`.

Tests assert that the pending-candidate and accepted-bundle digest derivations
agree. Latest native CI reruns for the test-only commits are not yet verified.


## 2026-11-29 revocation filtering and session-expiry propagation

The Android and iOS approval-context extractors now require the signed bundle's
`revocations` array and reject any release-authorisation key ID listed there.
They continue to enumerate all eligible roots rather than selecting the first.
Tests cover revoked-root rejection.

Android commits:
`77f6fcadce543e3032931a3bb76d731f90d56e57`,
`d456ee5b3394a674da3ea65a96550d61b444f751`.

iOS commits:
`699ec1207c14d5c707187228d709e6a570a2ada1`,
`253097c7e4b54f2ffde6c9262ebd0c900961e2e4`.

The Android companion now registers `SentryIQCompanionApplication` as its
runtime configuration provider. It deliberately returns nil, making the
unprovisioned build fail closed. The Activity's **Start owner bootstrap**
action uses the flow controller and distinguishes an expired/missing session
from a stale fresh-authentication window: missing authentication clears only
the native session cookie; stale fresh auth asks the owner to lock/unlock and
retains the still-valid session cookie.

Android commits:
`c75c8cc873919f962c3b8a303f7329ebbf58a49f`,
`3d386a41afb5474e57dbae444f76fa4f82081e81`,
`75ac4fb28ec5874275cd7c875bd26d39e2d3b602`.

The iOS HTTP client now captures a bounded 4 KiB error body before enforcing
JSON MIME type, because authentication errors are plain text. The iOS flow
coordinator exposes `onSessionExpired` for HTTP 401 or the missing-auth 403
body, but not the separate stale fresh-auth 403. The consuming app must wire
that callback to clear its native cookie and reconcile the WebView session.

iOS commits:
`593b0dd1259170c88edc9a33e365e89255f998c9`,
`37bcef842f3eac4be8e869c97417596e98f1ad9d`,
`b78cdf07c97ba2c1aed17d6e79727b9c43889100`,
`6a69e19e0416e8515e8a0ded93dc4f2a589cbc22`.

The server currently enforces a 15-minute idle timeout, 12-hour absolute
session timeout and 5-minute fresh-authentication window. Its
`sentryiq_lock_vault()` clears session data, expires the PHP session cookie
and destroys the session. The explicit CSRF-protected companion lock action
uses that same server operation; after redirect, server-rendered locked state
clears the native cookie copy. There is no separate logout endpoint in the
repository at present.

At code head `6a69e19e0416e8515e8a0ded93dc4f2a589cbc22`, Native TUF Core,
Release Manifest, PHP JCS, Bootstrap Security, PHP Syntax and Legacy Integrity
passed. Android Master Adapter and iOS Master Core were still running at last
poll; their results are pending. The new revoked-root and session-error changes
must not be counted as platform-verified until those jobs finish.

The next dependency is the explicit owner-start master-identity ceremony
(Phase 3.2). Bootstrap intentionally loads existing StrongBox/qualified-TEE
or Secure Enclave identity only and does not create keys implicitly. Fresh
install must complete the separate owner-start action first; restore or
partial identity must enter recovery, never key regeneration.


## Phase 3.2 owner-start identity prerequisite

The companion now exposes a separate **Set up master device** action. It
requires an app-owned configuration provider, explicit owner confirmation,
durable `NEVER_INITIALIZED` continuity evidence and an empty protected
trust-state location. A process-local 60-second single-use token is issued
only after the positive confirmation action and consumed before key creation.
The UI displays the separate signing and agreement SPKI fingerprints, key IDs,
hardware-assurance tier and device keyset digest. Existing complete keys are
only loaded; partial keys or unknown continuity require recovery. The default
Android Application returns nil configuration and `UNKNOWN` continuity, so
this repository's unprovisioned build cannot create master keys.

The iOS library has the corresponding explicit owner-start coordinator and
token guard, but there is no consuming iOS app target to host the UI or supply
durable continuity evidence.

See `phase-3-2-master-identity-creation-contract.md` for the full acceptance
contract and implementation evidence. No production keys or trust roots have
been generated or provisioned by this work.


## Phase 3.2 interrupted identity setup is recovery-required

Both native keystores now persist an in-progress marker before the first master
key is generated. The marker is not a completed-identity flag. It is removed
only after both keys are independently reloaded and qualified.

Android uses a separate HMAC alias in Android Keystore. It no longer deletes
surviving master-key aliases on failure. While the marker exists, lifecycle
status is incomplete and load, signing and ECDH are blocked. iOS uses a
ThisDeviceOnly Keychain marker before Secure Enclave key creation; while it
exists, lifecycle status is incomplete and load/sign/key-agreement are blocked.
Neither platform automatically clears an interrupted marker or regenerates
keys. Recovery/replacement remains a separate owner-authorized procedure.

Android implementation commit: `f2e9d8c021d65074244c15a5f8f0d2e6fc624485`.
iOS implementation commit: `b7afe2cf5e7b059a868d00243a2fdeef6e0d13ac`.

Native TUF Core passed on code head `b7afe2cf5e7b059a868d00243a2fdeef6e0d13ac`.
Android Master Adapter and iOS Master Core were still building at last poll;
platform compilation and tests are pending. Physical-device interruption and
recovery tests remain outstanding.


## 2026-12-03 correction: vault lock also signs out the PHP session

Source review of `app/Security/SecurityBootstrap.php` confirms that the
existing CSRF-protected `POST /index.php` lock handler calls
`sentryiq_lock_vault()`. That function empties `$_SESSION`, expires the
configured PHP session cookie, and calls `session_destroy()`. Therefore the
Android companion's lock action is also a full server-side sign-out; a second
logout endpoint is not required. The Activity now labels the action
**Lock & sign out** and reports failure to submit the server-side operation
without claiming sign-out succeeded.

Added regression coverage to
`tests/authenticated_session_expiry.test.php` proving that the lock helper
destroys the active PHP session, clears its in-memory values, and does not
restore authentication or CSRF state when the same session ID is reopened.
The PHP syntax workflow now executes this test. The test does not replace
physical-device verification of WebView cookie expiry and native cookie-jar
clearing. This correction supersedes earlier historical wording that treated
explicit web sign-out wiring as absent.


## 2026-12-03 lifecycle reconciliation

The Android Activity is more integrated than several earlier historical notes
in this document imply. Current code handles same-origin page completion,
reads the server-rendered vault-authentication state and configured session
cookie name, synchronizes only the named cookie for authenticated pages, and
clears the native cookie when the page is locked or the Activity stops or is
destroyed. Its **Lock & sign out** action clears the native cookie and submits
the existing CSRF-protected server lock operation. The server operation clears
session data, expires the PHP session cookie and destroys the PHP session.
The Activity also invokes the native bootstrap flow controller from its
separate owner action.

The PHP regression test for lock/sign-out invalidation now passes in CI. This
does not prove real WebView cookie expiry, Android lifecycle behaviour on a
physical device, or secure hardware qualification. The Android runtime
configuration provider remains intentionally unconfigured and fail-closed.
iOS remains library-only with no consuming application target or WebView
lifecycle entrypoint. Historical statements above that say Android has no
logout request, no bootstrap invocation, or no connected WebView lifecycle
are superseded by this section and the 2026-12-02 status correction.
