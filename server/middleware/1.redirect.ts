import type { Link } from '@/types'
import { isWebUrl } from '#shared/schemas/link'
import { parsePath, withQuery } from 'ufo'

const SOCIAL_BOTS = [
  'applebot',
  'discordbot',
  'facebot',
  'facebookexternalhit',
  'linkedinbot',
  'linkexpanding',
  'mastodon',
  'skypeuripreview',
  'slackbot',
  'slackbot-linkexpanding',
  'snapchat',
  'telegrambot',
  'tiktok',
  'twitterbot',
  'whatsapp',
]

const APPLE_DEVICE_UA_MARKERS = ['iphone', 'ipad', 'ipod', 'crios']

function isSocialBot(userAgent: string): boolean {
  const ua = userAgent.toLowerCase()
  return SOCIAL_BOTS.some(bot => ua.includes(bot))
}

function getDeviceRedirectUrl(userAgent: string, link: Link): string | null {
  if (!link.apple && !link.google)
    return null

  const ua = userAgent.toLowerCase()

  if (link.google && ua.includes('android')) {
    return link.google
  }

  if (link.apple && APPLE_DEVICE_UA_MARKERS.some(marker => ua.includes(marker))) {
    return link.apple
  }

  return null
}

function hasOgConfig(link: Link): boolean {
  return !!(link.title || link.image)
}

export default eventHandler(async (event) => {
  const { pathname: slug } = parsePath(event.path.replace(/^\/|\/$/g, ''))
  const { slugRegex, reserveSlug } = useAppConfig()
  const { homeURL, linkCacheTtl, caseSensitive, redirectWithQuery, redirectStatusCode } = useRuntimeConfig(event)
  const { cloudflare } = event.context

  if (event.path === '/' && homeURL)
    return sendRedirect(event, homeURL)

  const { notFoundRedirect } = useRuntimeConfig(event)
  // Bypass redirect check for notFoundRedirect path to prevent infinite loop
  if (notFoundRedirect && event.path === notFoundRedirect) {
    return
  }

  if (slug && !reserveSlug.includes(slug) && slugRegex.test(slug) && cloudflare) {
    let link: Link | null = null

    const lowerCaseSlug = slug.toLowerCase()
    link = await getLink(event, caseSensitive ? slug : lowerCaseSlug, linkCacheTtl)

    if (!caseSensitive && !link && lowerCaseSlug !== slug) {
      console.log('original slug fallback:', `slug:${slug} lowerCaseSlug:${lowerCaseSlug}`)
      link = await getLink(event, slug, linkCacheTtl)
    }

    if (link) {
      let locale: RedirectLocale | undefined
      const getLocale = () => {
        locale ??= resolveRedirectLocale(event)
        return locale
      }
      const sendNoStoreHtml = (html: string) => {
        setHeader(event, 'Content-Type', 'text/html; charset=utf-8')
        setHeader(event, 'Cache-Control', 'no-store')
        return html
      }

      // Defence in depth against pre-existing KV records created before the
      // http(s)-only schema was enforced. If the stored target URL (or any
      // platform-specific override that may be selected later) is not a
      // safe http(s) URL, refuse to redirect or render unsanitized content.
      if (!isWebUrl(link.url) || (link.apple && !isWebUrl(link.apple)) || (link.google && !isWebUrl(link.google))) {
        setHeader(event, 'Content-Type', 'text/html; charset=utf-8')
        setHeader(event, 'Cache-Control', 'no-store')
        setResponseStatus(event, 410)
        return '<!doctype html><meta charset=utf-8><title>Gone</title><h1>Link unavailable</h1><p>This link refers to an unsupported destination and has been disabled.</p>'
      }

      const hasPasswordProtection = !!(link.passwordHash || link.password)
      const { siteToken } = useRuntimeConfig(event)

      // Password protection check
      if (hasPasswordProtection) {
        const headerPassword = getHeader(event, 'x-link-password')

        const verifySubmitted = async (submitted: string): Promise<boolean> => {
          // Rate-limit each (slug, ip) tuple to mitigate brute-force.
          await enforceRateLimit(event, {
            bucket: `pwd:${slug}:${getClientIp(event)}`,
            limit: 10,
            windowSec: 60,
          })

          if (link!.passwordHash && link!.passwordSalt && link!.passwordAlgo) {
            return verifyLinkPassword(submitted, {
              passwordAlgo: link!.passwordAlgo,
              passwordSalt: link!.passwordSalt,
              passwordHash: link!.passwordHash,
            })
          }
          // Legacy plaintext path: constant-time compare against the stored
          // plaintext, then lazy-migrate the record to a PBKDF2 verifier.
          if (link!.password) {
            const ok = constantTimeEqualString(submitted, link!.password)
            if (ok) {
              try {
                const verifier = await hashLinkPassword(submitted)
                const migrated: typeof link = { ...link! }
                delete migrated.password
                migrated.passwordHash = verifier.passwordHash
                migrated.passwordSalt = verifier.passwordSalt
                migrated.passwordAlgo = verifier.passwordAlgo
                await putLink(event, migrated as never)
                // mutate in-memory copy so downstream branches do not re-use plaintext
                Object.assign(link!, migrated)
              }
              catch (err) {
                console.warn('[redirect] lazy password migration failed:', err)
              }
            }
            return ok
          }
          return false
        }

        if (event.method === 'POST') {
          const body = await readBody(event)
          const submittedPassword = body?.password
          const confirmToken = body?.confirmToken

          if (typeof submittedPassword === 'string' && submittedPassword.length > 0) {
            const ok = await verifySubmitted(submittedPassword)
            if (!ok) {
              return sendNoStoreHtml(generatePasswordHtml(slug, { hasError: true, locale: getLocale() }))
            }
            // Password correct: if unsafe, show warning page with a fresh
            // signed continuation token (NOT the plaintext password).
            if (link.unsafe && body?.confirm !== 'true') {
              const confirmTokenIssued = await issueConfirmToken(siteToken, slug)
              return sendNoStoreHtml(generateUnsafeWarningHtml(slug, link.url, { confirmToken: confirmTokenIssued, locale: getLocale() }))
            }
          }
          else if (typeof confirmToken === 'string' && body?.confirm === 'true') {
            // Continuation step: verify the signed token instead of trusting
            // a re-submitted plaintext password.
            const tokenOk = await verifyConfirmToken(siteToken, slug, confirmToken)
            if (!tokenOk) {
              return sendNoStoreHtml(generatePasswordHtml(slug, { hasError: true, locale: getLocale() }))
            }
          }
          else {
            return sendNoStoreHtml(generatePasswordHtml(slug, { locale: getLocale() }))
          }
        }
        else if (headerPassword) {
          const ok = await verifySubmitted(String(headerPassword))
          if (!ok) {
            throw createError({ status: 403, statusText: 'Incorrect password' })
          }
          if (link.unsafe && getHeader(event, 'x-link-confirm') !== 'true') {
            throw createError({ status: 403, statusText: 'Unsafe link: confirmation required (set x-link-confirm: true header)' })
          }
        }
        else {
          return sendNoStoreHtml(generatePasswordHtml(slug, { locale: getLocale() }))
        }
      }

      // Unsafe link warning (for links without password)
      if (!hasPasswordProtection && link.unsafe) {
        if (event.method === 'POST') {
          const body = await readBody(event)
          if (body?.confirm !== 'true') {
            return sendNoStoreHtml(generateUnsafeWarningHtml(slug, link.url, { locale: getLocale() }))
          }
        }
        else {
          return sendNoStoreHtml(generateUnsafeWarningHtml(slug, link.url, { locale: getLocale() }))
        }
      }

      event.context.link = link
      try {
        await useAccessLog(event)
      }
      catch (error) {
        console.error('Failed write access log:', error)
      }

      const userAgent = getHeader(event, 'user-agent') || ''
      const query = getQuery(event)
      const shouldRedirectWithQuery = link.redirectWithQuery ?? redirectWithQuery
      const buildTarget = (url: string) => shouldRedirectWithQuery ? withQuery(url, query) : url

      const deviceRedirectUrl = getDeviceRedirectUrl(userAgent, link)
      if (deviceRedirectUrl) {
        return sendRedirect(event, deviceRedirectUrl, +redirectStatusCode)
      }

      if (isSocialBot(userAgent) && hasOgConfig(link)) {
        const baseUrl = `${getRequestProtocol(event)}://${getRequestHost(event)}`
        const html = generateOgHtml(link, buildTarget(link.url), baseUrl)
        setHeader(event, 'Content-Type', 'text/html; charset=utf-8')
        return html
      }

      if (link.cloaking) {
        const baseUrl = `${getRequestProtocol(event)}://${getRequestHost(event)}`
        const html = generateCloakingHtml(link, buildTarget(link.url), baseUrl)
        setHeader(event, 'Content-Type', 'text/html; charset=utf-8')
        setHeader(event, 'Cache-Control', 'no-store, private')
        return html
      }

      return sendRedirect(event, buildTarget(link.url), +redirectStatusCode)
    }
    else {
      if (notFoundRedirect) {
        return sendRedirect(event, notFoundRedirect, 302)
      }

      throw createError({ status: 404, statusText: 'Link not found' })
    }
  }
})
