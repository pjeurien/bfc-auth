/**
 * Shared Big Office silent Keycloak SSO bootstrap helper.
 * Prevents redirect loops via a 15-second cooldown (`bfc-sso-ts`) and respects explicit sign-out (`bfc-logged-out`).
 */
export interface BfcSession {
  enabled: boolean
  username?: string | null
  is_admin?: boolean
  account_url?: string | null
}

export function maybeRedirectToSso(session: BfcSession | null, loginPath = '/api/auth/login'): boolean {
  if (session?.enabled && !session.username) {
    const params = new URLSearchParams(window.location.search)
    const loggedOut =
      params.get('logged_out') === '1' || sessionStorage.getItem('bfc-logged-out') === '1'
    const lastAttempt = Number(sessionStorage.getItem('bfc-sso-ts') || '0')
    if (loggedOut) {
      sessionStorage.removeItem('bfc-logged-out')
      return false
    }
    if (!params.has('auth') && Date.now() - lastAttempt > 15_000) {
      sessionStorage.setItem('bfc-sso-ts', String(Date.now()))
      window.location.replace(loginPath)
      return true
    }
  } else {
    sessionStorage.removeItem('bfc-sso-ts')
  }
  return false
}

export function markLoggedOut(): void {
  try {
    sessionStorage.setItem('bfc-logged-out', '1')
    sessionStorage.removeItem('bfc-sso-ts')
  } catch {
    // ignore
  }
}
