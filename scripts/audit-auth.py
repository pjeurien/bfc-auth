#!/usr/bin/env python3
"""
Verifies uniform Keycloak OIDC, cookie hardening, internal-key header stripping,
and silent auto-SSO bootstrap across all Big Office repositories, plus the
bfc-auth crate's own sources (src/lib.rs and frontend/sso.ts).

Trusted-header stripping must be an exact empty `proxy_set_header X-Bfc-... "";`
directive: substring mentions (comments, other directives) and pass-through
values do not count. Missing auth files are loud failures, never silent skips.
"""
import os
import re
import sys

REPOS_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
CRATE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
# Packages without this script's web-backend auth boundary are explicit exclusions.
# Missing auth files in every discovered web app remain loud failures.
NON_WEB_PACKAGES = {"big-ui", "big-mcp", "big-office-backup", "big-office-suite"}
SKIP = NON_WEB_PACKAGES | {"big-pentest"}

# Trusted identity headers acted on by bfc-auth src/lib.rs (internal_mcp_user
# reads x-bfc-internal-key, x-bfc-user-sub, x-bfc-user-name, x-bfc-user-admin).
# nginx must strip every one with an exact empty proxy_set_header directive.
TRUSTED_HEADERS = [
    "X-Bfc-Internal-Key",
    "X-Bfc-User-Sub",
    "X-Bfc-User-Name",
    "X-Bfc-User-Admin",
]

AUTH_NEEDLES = [
    ("PkceCodeChallenge", "PKCE"),
    ("HttpOnly", "HttpOnly cookie"),
    ("SameSite=Lax", "SameSite=Lax cookie"),
    ("__Host-", "__Host- cookie prefix"),
    ("valid_origin", "Origin CSRF check"),
]

SSO_NEEDLES = [
    ("bfc-sso-ts", "silent auto-SSO redirect"),
    ("bfc-logged-out", "logout guard"),
]


def read_text(path):
    with open(path, encoding="utf-8", errors="ignore") as f:
        return f.read()


def strip_directive_present(raw_nginx, header):
    """True only for an exact `proxy_set_header <Header> "";` strip directive.

    Substring mentions (comments, values of other directives) and pass-through
    values (e.g. `proxy_set_header X-Bfc-User-Sub $http_x_bfc_user_sub;`) do
    not count.
    """
    pattern = re.compile(
        r"^[ \t]*proxy_set_header[ \t]+"
        + re.escape(header)
        + r"[ \t]+\"\"[ \t]*;[ \t]*$",
        re.IGNORECASE | re.MULTILINE,
    )
    return pattern.search(raw_nginx) is not None


def proxy_location_blocks(raw_nginx):
    """Return each location block containing proxy_pass, including nested braces."""
    blocks = []
    current = None
    depth = 0
    for raw_line in raw_nginx.splitlines():
        # Fleet nginx files do not use '#' inside directive values. Removing
        # comments here prevents commented-out locations/directives counting.
        line = raw_line.split("#", 1)[0]
        stripped = line.strip()
        if current is None:
            if stripped.startswith("location") and "{" in stripped:
                current = [raw_line]
                depth = line.count("{") - line.count("}")
                if depth <= 0:
                    block = "\n".join(current)
                    if re.search(r"^[ \t]*proxy_pass[ \t]+", block, re.MULTILINE):
                        blocks.append(block)
                    current = None
                    depth = 0
            continue
        current.append(raw_line)
        depth += line.count("{") - line.count("}")
        if depth <= 0:
            block = "\n".join(current)
            if re.search(r"^[ \t]*proxy_pass[ \t]+", block, re.MULTILINE):
                blocks.append(block)
            current = None
            depth = 0
    return blocks


def is_backend_proxy_block(block):
    """True for proxy_pass targets on the Big Office `backend` service.

    Media/other infrastructure (for example Big Talk's LiveKit upstream) does
    not consume bfc-auth identity headers and is outside this script's boundary.
    """
    return re.search(
        r"^[ \t]*proxy_pass[ \t]+https?://backend(?::[0-9]+)?(?:/[^;]*)?[ \t]*;",
        block,
        re.IGNORECASE | re.MULTILINE,
    ) is not None


def check_nginx_strip(raw_nginx):
    """Issues for each Big Office backend proxy location lacking a strip."""
    blocks = [
        block
        for block in proxy_location_blocks(raw_nginx)
        if is_backend_proxy_block(block)
    ]
    if not blocks:
        return ["nginx.conf has no Big Office backend proxy location to audit"]
    issues = []
    for index, block in enumerate(blocks, 1):
        for hdr in TRUSTED_HEADERS:
            if not strip_directive_present(block, hdr):
                issues.append(
                    f"proxy location {index} missing exact strip directive: "
                    f"proxy_set_header {hdr} \"\";"
                )
    return issues


def check_auth_source(raw_auth, label):
    issues = [
        f"{label} missing {description}"
        for needle, description in AUTH_NEEDLES
        if needle not in raw_auth
    ]
    if "fn internal_mcp_user" in raw_auth and "constant_time_eq" not in raw_auth:
        issues.append(f"{label} accepts internal MCP key without constant_time_eq")
    return issues


def check_sso_source(raw_sso, label):
    return [
        f"{label} missing {description}"
        for needle, description in SSO_NEEDLES
        if needle not in raw_sso
    ]


def delegates_to_bfc_auth(app_dir, raw_auth):
    cargo_toml = os.path.join(app_dir, "backend", "Cargo.toml")
    if not os.path.exists(cargo_toml):
        return False
    cargo = read_text(cargo_toml)
    has_dep = re.search(r"^[ \t]*bfc-auth[ \t]*=", cargo, re.MULTILINE) is not None
    uses_crate = "bfc_auth::" in raw_auth
    return has_dep and uses_crate


def read_pin(app_dir):
    """The bfc-auth git revision an app builds against, or None."""
    cargo_toml = os.path.join(app_dir, "backend", "Cargo.toml")
    if not os.path.exists(cargo_toml):
        return None
    match = re.search(
        r'^[ \t]*bfc-auth[ \t]*=.*\brev[ \t]*=[ \t]*"([0-9a-f]+)"',
        read_text(cargo_toml),
        re.MULTILINE,
    )
    return match.group(1) if match else None


def check_pins(pins):
    """Every app must build against the same bfc-auth revision."""
    groups = {}
    for app, rev in sorted(pins.items()):
        groups.setdefault(rev, []).append(app)
    missing = groups.pop(None, [])
    issues = [f"no pinned bfc-auth revision: {', '.join(missing)}"] if missing else []
    if len(groups) > 1:
        issues.extend(f"{rev[:7]}: {', '.join(apps)}" for rev, apps in sorted(groups.items()))
    return issues


def audit_app(app_dir):
    """Audit one app directory. A missing backend/src/auth.rs is a loud failure."""
    issues = []
    auth_rs = os.path.join(app_dir, "backend", "src", "auth.rs")
    nginx_conf = os.path.join(app_dir, "frontend", "nginx.conf")
    app_vue = os.path.join(app_dir, "frontend", "src", "App.vue")

    if os.path.exists(auth_rs):
        raw_auth = read_text(auth_rs)
        if not delegates_to_bfc_auth(app_dir, raw_auth):
            issues.extend(check_auth_source(raw_auth, "backend/src/auth.rs"))
    else:
        issues.append("missing backend/src/auth.rs")

    if os.path.exists(nginx_conf):
        issues.extend(check_nginx_strip(read_text(nginx_conf)))

    if os.path.exists(app_vue):
        issues.extend(check_sso_source(read_text(app_vue), "frontend/src/App.vue"))

    return issues


def audit_crate(crate_dir):
    """Audit the bfc-auth crate's own sources. Missing files are loud failures."""
    issues = []
    lib_rs = os.path.join(crate_dir, "src", "lib.rs")
    sso_ts = os.path.join(crate_dir, "frontend", "sso.ts")

    if os.path.exists(lib_rs):
        issues.extend(check_auth_source(read_text(lib_rs), "bfc-auth src/lib.rs"))
    else:
        issues.append("bfc-auth crate missing src/lib.rs")

    if os.path.exists(sso_ts):
        issues.extend(check_sso_source(read_text(sso_ts), "bfc-auth frontend/sso.ts"))
    else:
        issues.append("bfc-auth crate missing frontend/sso.ts")

    return issues


def main():
    apps = sorted(
        d for d in os.listdir(REPOS_ROOT)
        if d.startswith("big-") and d not in SKIP and os.path.isdir(os.path.join(REPOS_ROOT, d))
    )

    failures = []
    checked = 0

    for app in apps:
        issues = audit_app(os.path.join(REPOS_ROOT, app))
        checked += 1
        if issues:
            failures.append((app, issues))
            print(f"FAIL  {app}: {', '.join(issues)}")
        else:
            print(f"PASS  {app}")

    pin_issues = check_pins({app: read_pin(os.path.join(REPOS_ROOT, app)) for app in apps})
    if pin_issues:
        failures.append(("bfc-auth versions", pin_issues))
        print(f"FAIL  bfc-auth versions: {'; '.join(pin_issues)}")
    else:
        print("PASS  bfc-auth versions")

    crate_issues = audit_crate(CRATE_DIR)
    if crate_issues:
        failures.append(("bfc-auth", crate_issues))
        print(f"FAIL  bfc-auth: {', '.join(crate_issues)}")
    else:
        print("PASS  bfc-auth")

    print(
        f"\nAudited {checked} Big Office apps plus the bfc-auth crate; "
        f"{len(failures)} auth uniformity failures."
    )
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
