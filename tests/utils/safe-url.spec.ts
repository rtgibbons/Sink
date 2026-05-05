import { describe, expect, it } from 'vitest'
import { assertSafeOutboundUrl, UnsafeUrlError } from '../../server/utils/safe-url'

describe('assertSafeOutboundUrl', () => {
  it('accepts ordinary https URLs', () => {
    expect(() => assertSafeOutboundUrl('https://example.com/path?q=1')).not.toThrow()
  })

  it('accepts http URLs on default ports', () => {
    expect(() => assertSafeOutboundUrl('http://example.com/')).not.toThrow()
    expect(() => assertSafeOutboundUrl('https://example.com:443/')).not.toThrow()
    expect(() => assertSafeOutboundUrl('http://example.com:80/')).not.toThrow()
  })

  it('rejects javascript:', () => {
    expect(() => assertSafeOutboundUrl('javascript:alert(1)')).toThrow(UnsafeUrlError)
  })

  it('rejects data:', () => {
    expect(() => assertSafeOutboundUrl('data:text/html,<script>alert(1)</script>')).toThrow(UnsafeUrlError)
  })

  it('rejects file:', () => {
    expect(() => assertSafeOutboundUrl('file:///etc/passwd')).toThrow(UnsafeUrlError)
  })

  it('rejects loopback IPv4', () => {
    expect(() => assertSafeOutboundUrl('http://127.0.0.1/')).toThrow(UnsafeUrlError)
    expect(() => assertSafeOutboundUrl('http://127.255.0.1/')).toThrow(UnsafeUrlError)
  })

  it('rejects loopback IPv6', () => {
    expect(() => assertSafeOutboundUrl('http://[::1]/')).toThrow(UnsafeUrlError)
  })

  it('rejects RFC1918 ranges', () => {
    expect(() => assertSafeOutboundUrl('http://10.0.0.1/')).toThrow(UnsafeUrlError)
    expect(() => assertSafeOutboundUrl('http://172.16.0.1/')).toThrow(UnsafeUrlError)
    expect(() => assertSafeOutboundUrl('http://172.31.255.255/')).toThrow(UnsafeUrlError)
    expect(() => assertSafeOutboundUrl('http://192.168.0.1/')).toThrow(UnsafeUrlError)
  })

  it('rejects 169.254.0.0/16 link-local (cloud metadata)', () => {
    expect(() => assertSafeOutboundUrl('http://169.254.169.254/')).toThrow(UnsafeUrlError)
  })

  it('rejects 0.0.0.0/8', () => {
    expect(() => assertSafeOutboundUrl('http://0.0.0.0/')).toThrow(UnsafeUrlError)
  })

  it('rejects CGNAT 100.64/10', () => {
    expect(() => assertSafeOutboundUrl('http://100.64.0.1/')).toThrow(UnsafeUrlError)
    expect(() => assertSafeOutboundUrl('http://100.127.255.255/')).toThrow(UnsafeUrlError)
  })

  it('rejects localhost variants', () => {
    expect(() => assertSafeOutboundUrl('http://localhost/')).toThrow(UnsafeUrlError)
    expect(() => assertSafeOutboundUrl('http://app.localhost/')).toThrow(UnsafeUrlError)
  })

  it('rejects bare hostnames without dots', () => {
    expect(() => assertSafeOutboundUrl('http://intranet/')).toThrow(UnsafeUrlError)
  })

  it('rejects non-default ports', () => {
    expect(() => assertSafeOutboundUrl('http://example.com:22/')).toThrow(UnsafeUrlError)
    expect(() => assertSafeOutboundUrl('http://example.com:6379/')).toThrow(UnsafeUrlError)
  })

  it('rejects unique-local IPv6 fc00::/7', () => {
    expect(() => assertSafeOutboundUrl('http://[fc00::1]/')).toThrow(UnsafeUrlError)
    expect(() => assertSafeOutboundUrl('http://[fd00::1]/')).toThrow(UnsafeUrlError)
  })

  it('rejects link-local IPv6 fe80::/10', () => {
    expect(() => assertSafeOutboundUrl('http://[fe80::1]/')).toThrow(UnsafeUrlError)
  })

  it('rejects garbage input', () => {
    expect(() => assertSafeOutboundUrl('not a url')).toThrow(UnsafeUrlError)
    expect(() => assertSafeOutboundUrl('')).toThrow(UnsafeUrlError)
  })
})
