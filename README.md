# `bfc-auth` — Unified Big Office Auth & Security Library

Shared Keycloak OIDC, session cookie, CSRF Origin, constant-time internal MCP key, and Big Audit logging crate for Big Office Rust backends, paired with a shared Vue silent-SSO helper (`frontend/sso.ts`) and suite-wide uniformity auditor (`scripts/audit-auth.py`).

## Rust Usage

```rust
let cfg = bfc_auth::AuthConfig::new(
    "BIG_BOOKMARKS",          // environment variable prefix
    "big-bookmarks",          // audit service slug
    "Big Bookmarks",          // display name
    "http://localhost:5180",  // default origin in development
);
let app = public.merge(bfc_auth::configure(protected, cfg).await);
```

## Sessions

Every app behaves the same; there are no per-app session settings.

- The identity provider decides how long a sign-in lasts. Sessions are rechecked with it every
  5 minutes and end at the latest one day after sign-in.
- Sessions live in memory. After a restart the app signs the user back in through the provider.
- Signing out ends the provider session, so other apps follow within 5 minutes.
- `offline_access` is never requested.

## Suite-Wide Uniformity Audit

```bash
python scripts/audit-auth.py
```

## Who may sign in

Only accounts with the realm role `user` or the admin role. An app that calls `admitting_clients()` also lets in accounts with the role `clients`; they arrive with `is_client = true`, their email only when Keycloak marks it verified, and the app must limit what they can do.
