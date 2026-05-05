// Apply baseline security headers to every response. Runs before the redirect
// middleware so headers reach static, dashboard, and template responses.
//
// CSP is shipped in Report-Only mode by default to avoid breaking legitimate
// dashboard widgets (Tailwind, Vite hydration, third-party fonts). Operators
// can flip NUXT_CSP_ENFORCE=true once a clean report period passes.
//
// The cloaking template intentionally embeds a third-party iframe; for those
// responses the redirect middleware sets its own Content-Type and may
// override frame-ancestors / frame-src.

const BASELINE_HEADERS: Record<string, string> = {
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'X-Frame-Options': 'DENY',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), interest-cohort=()',
}

const DEFAULT_CSP = [
  'default-src \'self\'',
  // Tailwind/inline-styles + Nuxt islands need 'unsafe-inline' for now;
  // future hardening: hash/nonce based CSP for inline styles.
  'style-src \'self\' \'unsafe-inline\'',
  'img-src \'self\' data: https:',
  'script-src \'self\'',
  'font-src \'self\' data:',
  'connect-src \'self\'',
  // Allow https iframes so the link cloaking template works; we still deny
  // being framed ourselves via frame-ancestors below.
  'frame-src \'self\' https:',
  'frame-ancestors \'none\'',
  'base-uri \'self\'',
  'form-action \'self\'',
].join('; ')

export default eventHandler((event) => {
  for (const [k, v] of Object.entries(BASELINE_HEADERS)) {
    setResponseHeader(event, k, v)
  }
  const enforce = process.env.NUXT_CSP_ENFORCE === 'true'
  setResponseHeader(event, enforce ? 'Content-Security-Policy' : 'Content-Security-Policy-Report-Only', DEFAULT_CSP)
})
