# Legacy multi-node topology cleanup

**Status:** First retirement pass complete on `cleanup/retire-legacy-node-topology`.
**Target architecture:** SentryIQ application host, one independent HelioHost verifier, and the owner's phone as master device.

## Removed in this pass

The following repository-only components were removed because they implement the retired A/B-to-Node-4 event topology and have no production deployment to preserve:

- Node A and Node B PHP verifier implementations.
- Node 4 monitor/runtime configuration, event runner, event client, report verifier, event store, and incident correlator.
- The `integrity_event.php` Node 4 endpoint.
- Node 4 and A/B-specific CLI scripts.
- Regression tests that exercised only the deleted A/B/Node 4 implementations.
- CI workflows dedicated to the retired multi-node implementation, including the v0.1.2 workflow that still executed deleted Node A/B/C and dual-node report tests.
- The duplicate `tuf-root-store.yml` workflow; its TUF root persistence and upstream patch checks are already covered by `tuf-patch-validation.yml`.
- Active Node 4 deployment/report-contract documentation and the active Cloudflare Node A runbook.

## Intentionally retained for redesign

These files were not bulk-deleted because they contain potential foundations for the single HelioHost verifier or the phone's trust decision. Their current identity and protocol assumptions are not approved for production:

- Node C / HelioHost verifier and its tests.
- Scheduled runner, verifier binding, report signer/verifier, evidence store, and release-state store.
- Private-host attestation client, collector, gate, nonce store, request handler, and verifier.
- Shared Sigstore, TUF, release artifact, origin-header, public-asset, and anti-rollback components.
- Archived historical topology documents and the Cloudflare worker archive.

## Safety boundary

This cleanup is repository retirement, not completion of the replacement verifier. The retained HelioHost-related components still require a single-verifier identity, independent trust bootstrap, read-only isolation proof, versioned signed-report contract, phone-side verification policy, and host/device acceptance testing. No production keys, credentials, or remote nodes are provisioned by this change.

## Follow-up required

1. Trace and adapt the retained Node C runtime into the single HelioHost verifier.
2. Replace legacy two-node report approval with master-phone verification of one independently signed verifier report.
3. Revisit the phase-1 dependency map, which records the pre-cleanup tree and must be treated as a historical audit snapshot until refreshed.
4. Re-run the applicable PHP, native, Gallery, release, and security checks after this cleanup commit; review any legacy workflow result against the retired test paths before merge.
