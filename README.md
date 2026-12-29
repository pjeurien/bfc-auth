# `bfc-auth` — Unified Big Office Auth & Security Library

Shared Keycloak OIDC, session cookie, CSRF Origin, constant-time internal MCP key, and Big Audit logging crate for Big Office Rust backends, paired with a shared Vue silent-SSO helper (`frontend/sso.ts`) and suite-wide uniformity auditor (`scripts/audit-auth.py`).

## Rust Usage

```rust
let app = public.merge(
    bfc_auth::configure(
        protected,
        bfc_auth::AuthConfig {
            env_prefix: "BIG_BOOKMARKS",
            service_name: "big-bookmarks",
            display_name: "Big Bookmarks",
            default_origin: "http://localhost:5180",
        },
    )
    .await,
);
```

## Suite-Wide Uniformity Audit

```bash
python scripts/audit-auth.py
```
