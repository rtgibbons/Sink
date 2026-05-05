// Gate /_docs/** behind admin auth.
//
// Even when NUXT_OPENAPI_RUNTIME=true, this middleware ensures the OpenAPI
// JSON / Scalar / Swagger UI is only served to authenticated admins. Bearer
// or session cookie both work; the auth middleware on /api/** does not run
// for /_docs/**, so we re-implement the minimum check here.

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

export default eventHandler(async (event) => {
  if (!event.path.startsWith('/_docs/'))
    return

  const { siteToken } = useRuntimeConfig(event)
  if (!siteToken || siteToken === '__nuxt_site_token_required__' || siteToken.length < 8) {
    throw createError({ status: 503, statusText: 'Server is not configured.' })
  }
  const expectedHash = await sha256Hex(siteToken)

  const bearer = getHeader(event, 'Authorization')?.replace(/^Bearer\s+/, '')
  if (bearer) {
    const presentedHash = await sha256Hex(bearer)
    if (constTimeStrEq(presentedHash, expectedHash))
      return
  }

  const sid = getCookie(event, 'sink_session')
  if (sid) {
    const { cloudflare } = event.context
    if (cloudflare?.env?.KV) {
      const sess = await cloudflare.env.KV.get(`session:${sid}`, { type: 'json' })
      if (sess)
        return
    }
  }

  // Send WWW-Authenticate so curl/CLI users know how to authenticate.
  setHeader(event, 'WWW-Authenticate', 'Bearer realm="sink-docs"')
  throw createError({ status: 401, statusText: 'Authentication required for /_docs' })
})
