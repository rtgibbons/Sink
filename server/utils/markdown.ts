import { ofetch } from 'ofetch'

const MAX_FETCH_BYTES = 1024 * 1024 // 1 MiB cap before we slice to 4096 chars
const MAX_OUTPUT_CHARS = 4096

const SAFE_HEADERS = {
  'Accept': 'text/markdown, text/html;q=0.9, */*;q=0.8',
  'Accept-Language': 'en',
  'User-Agent': 'SinkBot/1.0 (+https://github.com/rtgibbons/Sink)',
} as const

export async function fetchPageMarkdown(url: string, AI: Ai): Promise<string | null> {
  // Defence in depth: callers should already have validated the URL, but block
  // any unsafe URL that slipped through.
  try {
    assertSafeOutboundUrl(url)
  }
  catch (err) {
    if (err instanceof UnsafeUrlError) {
      console.warn(`[markdown] Blocked unsafe URL: ${err.message}`)
      return null
    }
    throw err
  }

  try {
    const response = await ofetch.raw(url, {
      headers: { ...SAFE_HEADERS },
      timeout: 5000,
      responseType: 'text',
      // Don't auto-follow redirects to non-HTTP(S) targets — but ofetch leverages
      // fetch which already only handles http(s).
    })

    const contentType = response.headers.get('content-type') || ''
    let body = response._data as string

    if (!body) {
      return null
    }

    // Cap raw body before any further processing.
    if (body.length > MAX_FETCH_BYTES) {
      body = body.slice(0, MAX_FETCH_BYTES)
    }

    if (contentType.includes('text/markdown')) {
      return body.slice(0, MAX_OUTPUT_CHARS)
    }

    if (contentType.includes('text/html')) {
      try {
        const result = await AI.toMarkdown({
          name: 'page.html',
          blob: new Blob([body], { type: 'text/html' }),
        })
        if (result.format === 'markdown' && result.data) {
          return result.data.slice(0, MAX_OUTPUT_CHARS)
        }
      }
      catch (err) {
        console.warn(`[markdown] AI.toMarkdown() failed for ${url}:`, err)
      }
    }
  }
  catch (err) {
    console.warn(`[markdown] Failed to fetch ${url}:`, err)
  }

  return null
}
