# PWA pairing example

Kind Knight is the **backend**. A Progressive Web App also needs frontend
pieces this package deliberately does not generate: a Web App Manifest,
icons, a service worker, and client-side offline storage/sync.

These files are a copyable starting point, not packaged runtime code:

| File | Purpose |
|---|---|
| `manifest.webmanifest` | Installability metadata. Replace name/icons/theme with your app’s. Put icons under `static/icons/`. |
| `sw.js` | Example service worker. Serve it from the **site root** as `/sw.js` (a copy under `/static/` can only control `/static/`). Bump `CACHE_VERSION` every deployment. |
| `register.js` | Registration snippet; failures must never break the app. |
| `offline.html` | Put a small offline fallback page at `static/offline.html`. |

## Caching rules in the example

- Static assets (`/static/*`): cache-first.
- Navigations: network-first, cached-shell/offline fallback.
- **Never cached:** `/auth/*`, `/api/*`, `/health`, non-GET requests.
  Authenticated or per-user HTML must not be put in a shared cache.

## Offline writes

Cache-first reads are not offline sync. For writes made offline:

1. Queue mutations client-side (IndexedDB outbox) with a client-generated
   idempotency key.
2. Replay on reconnect (`online` event, Background Sync where available).
3. Send the idempotency key with each replayed mutation; the server
   deduplicates retries.
4. Conflict resolution (last-write-wins vs. merge prompts) is app-specific
   and belongs in your frontend + API design.

## Serving notes

- Serve over HTTPS (required for installability and service workers, except `localhost`).
- Add a CSP that allows your worker/manifest, e.g. `worker-src 'self'; manifest-src 'self'`
  via `SecurityConfig(csp=CspConfig(...))`.
- Keep `/auth/*` out of every cache on both sides; OAuth redirects rely on
  short-lived cookies.
