# Fixture: crate directory intentionally missing src/lib.rs and frontend/sso.ts.

`audit_crate` on this directory must fail loudly, listing both missing files
(the crate's own sources were previously never audited at all).
