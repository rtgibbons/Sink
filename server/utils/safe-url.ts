// Validate outbound URLs before issuing fetches from server-side code paths
// (e.g. AI slug generation). Prevents SSRF against private/loopback ranges.
// DNS rebinding is residual risk: Workers does not expose DNS resolution, so
// hostname-based screening + Cloudflare egress controls are the boundary.

const PRIVATE_IPV4_PATTERNS: RegExp[] = [
  /^0\./, // 0.0.0.0/8
  /^10\./, // 10.0.0.0/8
  /^127\./, // 127.0.0.0/8 loopback
  /^169\.254\./, // 169.254.0.0/16 link-local
  /^172\.(1[6-9]|2\d|3[01])\./, // 172.16.0.0/12
  /^192\.168\./, // 192.168.0.0/16
  /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./, // 100.64.0.0/10 CGNAT
]

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
  'broadcasthost',
])

const ALLOWED_PORTS = new Set(['', '80', '443'])

function isIpv4(host: string): boolean {
  const parts = host.split('.')
  if (parts.length !== 4)
    return false
  return parts.every((p) => {
    if (!/^\d+$/.test(p))
      return false
    const n = Number(p)
    return n >= 0 && n <= 255
  })
}

function isPrivateIpv4(host: string): boolean {
  return PRIVATE_IPV4_PATTERNS.some(re => re.test(host))
}

function isBlockedIpv6(host: string): boolean {
  // host inside brackets per WHATWG URL parsing
  const inner = host.replace(/^\[|\]$/g, '').toLowerCase()
  if (inner === '::1' || inner === '::')
    return true
  // link-local fe80::/10
  if (/^fe[89ab][0-9a-f]?:/.test(inner))
    return true
  // unique-local fc00::/7
  if (/^f[cd][0-9a-f]{0,2}:/.test(inner))
    return true
  // IPv4-mapped private (::ffff:127.0.0.1 etc.)
  const v4Mapped = inner.match(/::ffff:([0-9.]+)$/)
  if (v4Mapped && isIpv4(v4Mapped[1]!) && isPrivateIpv4(v4Mapped[1]!))
    return true
  return false
}

export class UnsafeUrlError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'UnsafeUrlError'
  }
}

export function assertSafeOutboundUrl(input: string): URL {
  let parsed: URL
  try {
    parsed = new URL(input)
  }
  catch {
    throw new UnsafeUrlError('Invalid URL')
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new UnsafeUrlError(`Disallowed protocol: ${parsed.protocol}`)
  }

  if (!ALLOWED_PORTS.has(parsed.port)) {
    throw new UnsafeUrlError(`Disallowed port: ${parsed.port}`)
  }

  const hostnameRaw = parsed.hostname
  const hostname = hostnameRaw.toLowerCase()

  if (BLOCKED_HOSTNAMES.has(hostname)) {
    throw new UnsafeUrlError(`Disallowed hostname: ${hostname}`)
  }

  // .localhost suffix is reserved (RFC 6761) and must not resolve externally.
  if (hostname === 'localhost' || hostname.endsWith('.localhost')) {
    throw new UnsafeUrlError(`Disallowed hostname: ${hostname}`)
  }

  // Bracketed IPv6 literal
  if (hostname.startsWith('[') && hostname.endsWith(']')) {
    if (isBlockedIpv6(hostname)) {
      throw new UnsafeUrlError(`Disallowed IPv6 literal: ${hostname}`)
    }
    return parsed
  }

  if (isIpv4(hostname)) {
    if (isPrivateIpv4(hostname)) {
      throw new UnsafeUrlError(`Disallowed IPv4 literal: ${hostname}`)
    }
    return parsed
  }

  // Hostname must contain a dot (reject single-label names which can resolve
  // to LAN-only services depending on resolver configuration).
  if (!hostname.includes('.')) {
    throw new UnsafeUrlError(`Disallowed bare hostname: ${hostname}`)
  }

  return parsed
}
