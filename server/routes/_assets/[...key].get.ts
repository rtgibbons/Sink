import { LinkSchema } from '#shared/schemas/link'

const slugValidator = LinkSchema.shape.slug

export default eventHandler(async (event) => {
  const { cloudflare } = event.context
  const { R2 } = cloudflare.env
  const key = getRouterParam(event, 'key')

  if (!key) {
    throw createError({ status: 400, statusText: 'Key is required' })
  }

  // Only allow access to images/ path
  if (!key.startsWith('images/')) {
    throw createError({ status: 403, statusText: 'Access denied' })
  }

  // Validate slug in path: images/{slug}/{filename}
  const parts = key.split('/')
  if (parts.length < 3) {
    throw createError({ status: 400, statusText: 'Invalid path format' })
  }

  const slug = parts[1]
  const slugResult = slugValidator.safeParse(slug)
  if (!slugResult.success) {
    throw createError({ status: 400, statusText: 'Invalid slug format' })
  }

  const object = await R2.get(key)

  if (!object) {
    throw createError({ status: 404, statusText: 'Image not found' })
  }

  const allowedTypes = new Set(['image/jpeg', 'image/png', 'image/webp', 'image/gif'])
  const contentType = object.httpMetadata?.contentType || 'application/octet-stream'

  // Refuse to serve anything that isn't an allowlisted image type. Older
  // records uploaded before sniffing may carry untrusted content types; treat
  // those as 415.
  if (!allowedTypes.has(contentType)) {
    throw createError({ status: 415, statusText: 'Unsupported asset type' })
  }

  setHeader(event, 'Content-Type', contentType)
  setHeader(event, 'X-Content-Type-Options', 'nosniff')
  setHeader(event, 'Content-Security-Policy', 'default-src \'none\'; img-src \'self\'; style-src \'none\'; script-src \'none\'')
  setHeader(event, 'Cache-Control', 'public, max-age=31536000, immutable')
  setHeader(event, 'ETag', object.etag)

  return object.body
})
