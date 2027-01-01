#!/usr/bin/env python3
"""Regression tests for scripts/audit-auth.py (BFC-AUTH-SCRIPT source fix).

Added by the source-fix track and deliberately NOT executed there (no target
code execution). Run manually when permitted:

    python scripts/test_audit_auth.py
"""
import importlib.util
import os
import unittest

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
FIXTURES = os.path.join(SCRIPT_DIR, "fixtures")


def load_audit_module():
    spec = importlib.util.spec_from_file_location(
        "audit_auth", os.path.join(SCRIPT_DIR, "audit-auth.py")
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


audit_auth = load_audit_module()


def fixture_path(*parts):
    return os.path.join(FIXTURES, *parts)


def read_fixture(*parts):
    with open(fixture_path(*parts), encoding="utf-8") as f:
        return f.read()


class TrustedHeaderSetTests(unittest.TestCase):
    def test_trusted_headers_match_crate_source(self):
        # Complete set derived from bfc-auth src/lib.rs internal_mcp_user, which
        # reads x-bfc-internal-key, x-bfc-user-sub, x-bfc-user-name and
        # x-bfc-user-admin. X-Bfc-User-Name must not be omitted again.
        self.assertEqual(
            audit_auth.TRUSTED_HEADERS,
            [
                "X-Bfc-Internal-Key",
                "X-Bfc-User-Sub",
                "X-Bfc-User-Name",
                "X-Bfc-User-Admin",
            ],
        )

    def test_non_web_packages_are_explicit_exclusions(self):
        self.assertEqual(
            audit_auth.NON_WEB_PACKAGES,
            {"big-ui", "big-mcp", "big-office-backup", "big-office-suite"},
        )
        self.assertTrue(audit_auth.NON_WEB_PACKAGES.issubset(audit_auth.SKIP))


class NginxStripDirectiveTests(unittest.TestCase):
    def test_exact_four_header_strip_passes(self):
        raw = read_fixture("nginx-strip-all-four.conf")
        self.assertEqual(audit_auth.check_nginx_strip(raw), [])

    def test_missing_user_name_strip_fails(self):
        raw = read_fixture("nginx-strip-missing-user-name.conf")
        issues = audit_auth.check_nginx_strip(raw)
        self.assertEqual(len(issues), 1)
        self.assertIn("X-Bfc-User-Name", issues[0])

    def test_pass_through_configuration_fails(self):
        raw = read_fixture("nginx-pass-through.conf")
        issues = audit_auth.check_nginx_strip(raw)
        self.assertEqual(len(issues), len(audit_auth.TRUSTED_HEADERS))
        for hdr in audit_auth.TRUSTED_HEADERS:
            self.assertTrue(any(hdr in issue for issue in issues), hdr)

    def test_substring_only_configuration_fails(self):
        raw = read_fixture("nginx-substring-only.conf")
        issues = audit_auth.check_nginx_strip(raw)
        self.assertEqual(len(issues), len(audit_auth.TRUSTED_HEADERS))

    def test_secure_location_does_not_mask_pass_through_location(self):
        raw = read_fixture("nginx-mixed-locations.conf")
        issues = audit_auth.check_nginx_strip(raw)
        self.assertEqual(len(issues), len(audit_auth.TRUSTED_HEADERS))
        self.assertTrue(all("proxy location 2" in issue for issue in issues), issues)

    def test_non_backend_media_upstream_is_outside_identity_boundary(self):
        raw = read_fixture("nginx-backend-and-livekit.conf")
        self.assertEqual(audit_auth.check_nginx_strip(raw), [])
        self.assertTrue(audit_auth.is_backend_proxy_block("proxy_pass http://backend:3012;"))
        self.assertFalse(audit_auth.is_backend_proxy_block("proxy_pass http://livekit:7880/;"))

    def test_no_proxy_location_fails_closed(self):
        self.assertTrue(audit_auth.check_nginx_strip("server { listen 80; }"))

    def test_individual_directive_matching(self):
        present = audit_auth.strip_directive_present
        self.assertTrue(present('proxy_set_header X-Bfc-User-Name "";', "X-Bfc-User-Name"))
        self.assertTrue(
            present('  proxy_set_header   x-bfc-user-name   "" ;  ', "X-Bfc-User-Name")
        )
        # Pass-through value is not a strip.
        self.assertFalse(
            present(
                "proxy_set_header X-Bfc-User-Name $http_x_bfc_user_name;",
                "X-Bfc-User-Name",
            )
        )
        # Comment mention is not a strip.
        self.assertFalse(present("# TODO strip X-Bfc-User-Name", "X-Bfc-User-Name"))
        # Header name appearing as another directive's value is not a strip.
        self.assertFalse(
            present("proxy_set_header X-Ignore-Me X-Bfc-User-Name;", "X-Bfc-User-Name")
        )
        # A strip for a different header does not satisfy this one.
        self.assertFalse(present('proxy_set_header X-Bfc-User-Sub "";', "X-Bfc-User-Name"))


class MissingAuthFileTests(unittest.TestCase):
    def test_app_missing_auth_rs_fails_loudly(self):
        issues = audit_auth.audit_app(fixture_path("app-missing-auth"))
        self.assertTrue(
            any("missing backend/src/auth.rs" in issue for issue in issues), issues
        )

    def test_app_ok_passes(self):
        self.assertEqual(audit_auth.audit_app(fixture_path("app-ok")), [])

    def test_crate_missing_sources_fail_loudly(self):
        issues = audit_auth.audit_crate(fixture_path("crate-missing-sources"))
        self.assertTrue(any("src/lib.rs" in issue for issue in issues), issues)
        self.assertTrue(any("frontend/sso.ts" in issue for issue in issues), issues)

    def test_crate_ok_passes(self):
        self.assertEqual(audit_auth.audit_crate(fixture_path("crate-ok")), [])

    def test_real_crate_sources_are_audited_and_pass(self):
        # Guards that the crate's own src/lib.rs and frontend/sso.ts are inside
        # the audit scope (previously never audited at all).
        self.assertEqual(audit_auth.audit_crate(audit_auth.CRATE_DIR), [])


class PinTests(unittest.TestCase):
    def test_equal_revisions_pass(self):
        self.assertEqual(audit_auth.check_pins({"big-a": "abc123", "big-b": "abc123"}), [])

    def test_two_revisions_name_both_groups(self):
        issues = " ".join(
            audit_auth.check_pins({"big-a": "abc123", "big-b": "def456", "big-c": "abc123"})
        )
        self.assertIn("abc123: big-a, big-c", issues)
        self.assertIn("def456: big-b", issues)

    def test_missing_revision_is_reported(self):
        issues = " ".join(audit_auth.check_pins({"big-a": "abc123", "big-b": None}))
        self.assertIn("big-b", issues)


if __name__ == "__main__":
    unittest.main()
