// Admin auth middleware for /api/**.
//
// Two acceptable credentials:
//   1. Bearer Authorization header (kept for non-browser/automation clients).
//   2. HttpOnly session cookie issued by /api/login on successful verify.
//
// The site token is compared against its SHA-256 digest in constant time so
// the raw secret never sits next to the inbound value during comparison.
// Verify endpoint is rate limited to mitigate brute-forcing.

const STATE_CHANGING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])

async function sha256Hex(input: string): Promise<string> {
  const data = new TextEncoder().encode(input)
  const digest = await crypto.subtle.digest('SHA-256', data)
  const bytes = new Uint8Array(digest)
  let out = ''
  for (let i = 0; i < bytes.length; i++) out += bytes[i]!.toString(16).padStart(2, '0')
  return out
}

function constTimeStrEq(a: string, b: string): boolean {
  if (a.length !== b.length)
    return false
  let diff = 0
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i)
  return diff === 0
}

interface SessionData {
  issuedAt: number
  csrf: string
}

async function readSession(event: import('h3').H3Event, sid: string): Promise<SessionData | null> {
  const { cloudflare } = event.context
  if (!cloudflare?.env?.KV)
    return null
  const v = await cloudflare.env.KV.get(`session:${sid}`, { type: 'json' })
  return (v as SessionData | null) ?? null
}

export default eventHandler(async (event) => {
  if (!event.path.startsWith('/api/'))
    return

  // Tighter rate limit on /api/verify since it's the brute-force surface.
  if (event.path === '/api/verify') {
    await enforceRateLimit(event, {
      bucket: `verify:${getClientIp(event)}`,
      limit: 10,
      windowSec: 60,
    })
  }

  const { siteToken } = useRuntimeConfig(event)

  // Fail closed if the runtime token is missing/placeholder. This catches the
  // case where Workers Secrets were not bound to the deployment.
  if (!siteToken || siteToken === '__nuxt_site_token_required__' || siteToken.length < 8) {
    throw createError({ status: 503, statusText: 'Server is not configured (NUXT_SITE_TOKEN missing).' })
  }

  const expectedHash = await sha256Hex(siteToken)

  const bearer = getHeader(event, 'Authorization')?.replace(/^Bearer\s+/, '')
  if (bearer && bearer.length < 8) {
    throw createError({ status: 401, statusText: 'Token is too short' })
  }

  let authed = false

  if (bearer) {
    const presentedHash = await sha256Hex(bearer)
    if (constTimeStrEq(presentedHash, expectedHash)) {
      authed = true
    }
  }

  // Session cookie path.
  const sid = getCookie(event, 'sink_session')
  let session: SessionData | null = null
  if (!authed && sid) {
    session = await readSession(event, sid)
    if (session) {
      authed = true
    }
  }

  if (!authed) {
    throw createError({ status: 401, statusText: 'Unauthorized' })
  }

  // Bound expensive analytics queries even from authenticated callers. A
  // compromised dashboard session should not be able to spray the analytics
  // dataset.
  if (event.path.startsWith('/api/logs/') || event.path.startsWith('/api/stats/')) {
    await enforceRateLimit(event, {
      bucket: `analytics:${getClientIp(event)}`,
      limit: 60,
      windowSec: 60,
    })
  }

  // Double-submit CSRF check for state-changing requests when the caller is
  // session-authenticated (not bearer). Bearer clients are typically scripts
  // that supply their own credentials per request and are not vulnerable to
  // CSRF.
  if (session && STATE_CHANGING_METHODS.has(event.method)) {
    const csrfHeader = getHeader(event, 'x-csrf-token')
    if (!csrfHeader || !constTimeStrEq(csrfHeader, session.csrf)) {
      throw createError({ status: 403, statusText: 'CSRF token missing or invalid' })
    }
  }
})
