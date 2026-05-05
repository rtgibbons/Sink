import type { H3Event } from 'h3'

// KV-backed sliding-window rate limiter.
//
// We use Cloudflare-native rate limiting where feasible, but the worker
// rate-limiting binding is account/plan-dependent. This KV-based fallback is
// portable across deployments. Counters are bucketed per `windowSec`; a key
// expires automatically once the TTL passes, so we do not need a sweeper.
//
// Document choice in SECURITY_REMEDIATION.md: this is the documented KV
// fallback. Bucket granularity = windowSec (e.g. 60s). Two adjacent buckets
// are checked to approximate a sliding window.

export interface RateLimitOptions {
  bucket: string // identifier (e.g. `pwd:${slug}:${ip}`)
  limit: number // max events per window
  windowSec: number // window size in seconds (1..3600 reasonable)
}

export interface RateLimitResult {
  allowed: boolean
  remaining: number
  retryAfterSec: number
}

function clientIp(event: H3Event): string {
  // Cloudflare sets cf-connecting-ip; fall back to forwarded chain or unknown.
  return (
    getHeader(event, 'cf-connecting-ip')
    || getHeader(event, 'x-real-ip')
    || (getHeader(event, 'x-forwarded-for')?.split(',')[0]?.trim())
    || 'unknown'
  )
}

export function getClientIp(event: H3Event): string {
  return clientIp(event)
}

export async function rateLimit(event: H3Event, opts: RateLimitOptions): Promise<RateLimitResult> {
  const { cloudflare } = event.context
  if (!cloudflare?.env?.KV) {
    return { allowed: true, remaining: opts.limit, retryAfterSec: 0 }
  }
  const KV = cloudflare.env.KV
  const now = Math.floor(Date.now() / 1000)
  const window = Math.floor(now / opts.windowSec)
  const prevWindow = window - 1
  const keyCurr = `ratelimit:${opts.bucket}:${window}`
  const keyPrev = `ratelimit:${opts.bucket}:${prevWindow}`

  const [currStr, prevStr] = await Promise.all([
    KV.get(keyCurr),
    KV.get(keyPrev),
  ])
  const curr = Number(currStr) || 0
  const prev = Number(prevStr) || 0

  // Approximate sliding window: weight the previous bucket by remaining time.
  const elapsedInWindow = now - window * opts.windowSec
  const weight = Math.max(0, 1 - elapsedInWindow / opts.windowSec)
  const effective = curr + prev * weight

  if (effective >= opts.limit) {
    const retryAfter = (window + 1) * opts.windowSec - now
    return { allowed: false, remaining: 0, retryAfterSec: Math.max(1, retryAfter) }
  }

  // Increment current bucket. KV.put with TTL ~ 2 windows so prev-bucket reads
  // remain accurate.
  const next = curr + 1
  await KV.put(keyCurr, String(next), { expirationTtl: Math.max(60, opts.windowSec * 2) })
  return { allowed: true, remaining: Math.max(0, opts.limit - Math.ceil(effective) - 1), retryAfterSec: 0 }
}

export async function enforceRateLimit(event: H3Event, opts: RateLimitOptions): Promise<void> {
  const result = await rateLimit(event, opts)
  if (!result.allowed) {
    setHeader(event, 'Retry-After', String(result.retryAfterSec))
    throw createError({ status: 429, statusText: 'Too Many Requests' })
  }
}
