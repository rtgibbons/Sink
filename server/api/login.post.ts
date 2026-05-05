// Issue an HttpOnly session cookie after the bearer token has been verified
// by the auth middleware. Bearer auth still works for scripts; the dashboard
// prefers the cookie session which avoids holding the raw token in
// localStorage.

const SESSION_TTL_SECONDS = 12 * 60 * 60 // 12 hours

defineRouteMeta({
  openAPI: {
    description: 'Exchange a verified bearer token for an HttpOnly session cookie',
    security: [{ bearerAuth: [] }],
  },
})

function toBase64Url(bytes: Uint8Array): string {
  let s = ''
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]!)
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

export default eventHandler(async (event) => {
  // Auth middleware has already verified the bearer for /api/** before this
  // handler runs.
  const { cloudflare } = event.context
  if (!cloudflare?.env?.KV) {
    throw createError({ status: 500, statusText: 'Session storage unavailable' })
  }

  const sid = toBase64Url(crypto.getRandomValues(new Uint8Array(32)))
  const csrf = toBase64Url(crypto.getRandomValues(new Uint8Array(32)))
  await cloudflare.env.KV.put(
    `session:${sid}`,
    JSON.stringify({ issuedAt: Math.floor(Date.now() / 1000), csrf }),
    { expirationTtl: SESSION_TTL_SECONDS },
  )

  // Use __Host- prefix when possible: requires Path=/, Secure, no Domain.
  // Cookie name is left as `sink_session` so existing reverse proxies (without
  // host-prefix support) still work; switch via env if hardened deployment is
  // wanted.
  setCookie(event, 'sink_session', sid, {
    httpOnly: true,
    secure: true,
    sameSite: 'strict',
    path: '/',
    maxAge: SESSION_TTL_SECONDS,
  })

  return { csrf, expiresIn: SESSION_TTL_SECONDS }
})
