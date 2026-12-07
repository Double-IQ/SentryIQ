# SentryIQ installable web app shell

The main vault entry point advertises a standards-based web app manifest and registers a same-origin service worker on secure contexts. The worker uses a strict allowlist for public CSS and image assets only.

**Privacy boundary:** no HTML navigations, login responses, authenticated pages, API responses, documents, gallery images, vault records, passkey data, or POST requests are cached. This is an installability/static-asset optimisation, not an offline vault mode. If the network is unavailable, the application must not display stale authenticated content or imply that private operations are available offline.

The worker does not intercept navigation. Existing server authentication, session, CSP, and cache-control behaviour remains authoritative. Hosting acceptance must verify that the manifest, service worker, and referenced assets are served from the canonical HTTPS origin with correct content types.

The release builder packages tracked source files, so the PWA shell is included in the release archive. The PHP lint workflow runs `tests/pwa_shell.test.php` to guard the privacy boundary and installability wiring.
