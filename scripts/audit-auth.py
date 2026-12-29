#!/usr/bin/env python3
"""
Verifies uniform Keycloak OIDC, cookie hardening, internal-key header stripping,
and silent auto-SSO bootstrap across all Big Office repositories.
"""
import os
import sys

REPOS_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
SKIP = {"big-ui", "big-mcp", "big-pentest"}

apps = sorted(
    d for d in os.listdir(REPOS_ROOT)
    if d.startswith("big-") and d not in SKIP and os.path.isdir(os.path.join(REPOS_ROOT, d))
)

failures = []
checked = 0

for app in apps:
    app_dir = os.path.join(REPOS_ROOT, app)
    auth_rs = os.path.join(app_dir, "backend", "src", "auth.rs")
    nginx_conf = os.path.join(app_dir, "frontend", "nginx.conf")
    app_vue = os.path.join(app_dir, "frontend", "src", "App.vue")
    if not os.path.exists(auth_rs):
        continue
    checked += 1
    issues = []

    raw_auth = open(auth_rs, encoding="utf-8", errors="ignore").read()
    for needle, label in [
        ("PkceCodeChallenge", "PKCE"),
        ("HttpOnly", "HttpOnly cookie"),
        ("SameSite=Lax", "SameSite=Lax cookie"),
        ("__Host-", "__Host- cookie prefix"),
        ("valid_origin", "Origin CSRF check"),
    ]:
        if needle not in raw_auth:
            issues.append(f"backend missing {label}")
    if "fn internal_mcp_user" in raw_auth and "constant_time_eq" not in raw_auth:
        issues.append("backend accepts internal MCP key without constant_time_eq")

    if os.path.exists(nginx_conf):
        raw_nginx = open(nginx_conf, encoding="utf-8", errors="ignore").read()
        for hdr in ["X-Bfc-Internal-Key", "X-Bfc-User-Sub", "X-Bfc-User-Admin"]:
            if hdr not in raw_nginx:
                issues.append(f"nginx.conf does not strip {hdr}")

    if os.path.exists(app_vue):
        raw_vue = open(app_vue, encoding="utf-8", errors="ignore").read()
        if "bfc-sso-ts" not in raw_vue:
            issues.append("App.vue missing silent auto-SSO redirect")
        if "bfc-logged-out" not in raw_vue:
            issues.append("App.vue missing logout guard")

    if issues:
        failures.append((app, issues))
        print(f"FAIL  {app}: {', '.join(issues)}")
    else:
        print(f"PASS  {app}")

print(f"\nAudited {checked} Big Office apps; {len(failures)} with auth uniformity issues.")
sys.exit(1 if failures else 0)
