// Fixture: minimal crate lib.rs containing every required uniformity marker.
// audit_crate on fixtures/crate-ok must PASS.
use openidconnect::PkceCodeChallenge;

pub fn valid_origin() -> bool {
    true
}

fn internal_mcp_user() {}
fn constant_time_eq() {}

pub const SESSION_COOKIE: &str =
    "__Host-BIG_APP_session=abc; Path=/; HttpOnly; SameSite=Lax; Max-Age=3600; Secure";
