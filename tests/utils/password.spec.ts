import { describe, expect, it } from 'vitest'
import {
  constantTimeEqualString,
  hashLinkPassword,
  issueConfirmToken,
  stripPasswordMaterial,
  verifyConfirmToken,
  verifyLinkPassword,
} from '../../server/utils/password'

describe('password verifier', () => {
  it('hashes and verifies a known password', async () => {
    const v = await hashLinkPassword('correct horse battery staple')
    expect(v.passwordAlgo).toBe('pbkdf2-sha256-v1')
    expect(v.passwordHash).toBeTruthy()
    expect(v.passwordSalt).toBeTruthy()
    expect(await verifyLinkPassword('correct horse battery staple', v)).toBe(true)
    expect(await verifyLinkPassword('wrong password', v)).toBe(false)
  })

  it('produces unique salts per hash', async () => {
    const a = await hashLinkPassword('same-password')
    const b = await hashLinkPassword('same-password')
    expect(a.passwordSalt).not.toBe(b.passwordSalt)
    expect(a.passwordHash).not.toBe(b.passwordHash)
  })

  it('rejects unknown algo', async () => {
    const v = await hashLinkPassword('p')
    const ok = await verifyLinkPassword('p', { ...v, passwordAlgo: 'something-else' as never })
    expect(ok).toBe(false)
  })
})

describe('confirm token', () => {
  it('round-trips a valid token', async () => {
    const tok = await issueConfirmToken('secret', 'slug-a')
    expect(await verifyConfirmToken('secret', 'slug-a', tok)).toBe(true)
  })

  it('rejects token issued for another slug', async () => {
    const tok = await issueConfirmToken('secret', 'slug-a')
    expect(await verifyConfirmToken('secret', 'slug-b', tok)).toBe(false)
  })

  it('rejects token signed with another secret', async () => {
    const tok = await issueConfirmToken('secret-1', 'slug-a')
    expect(await verifyConfirmToken('secret-2', 'slug-a', tok)).toBe(false)
  })

  it('rejects expired token', async () => {
    const past = Math.floor(Date.now() / 1000) - 7200
    const tok = await issueConfirmToken('secret', 'slug-a', past)
    expect(await verifyConfirmToken('secret', 'slug-a', tok)).toBe(false)
  })

  it('rejects malformed token', async () => {
    expect(await verifyConfirmToken('secret', 'slug-a', '')).toBe(false)
    expect(await verifyConfirmToken('secret', 'slug-a', 'not.a.token')).toBe(false)
    expect(await verifyConfirmToken('secret', 'slug-a', 'one-part')).toBe(false)
  })
})

describe('constantTimeEqualString', () => {
  it('matches identical strings', () => {
    expect(constantTimeEqualString('abc', 'abc')).toBe(true)
  })
  it('rejects strings of different lengths', () => {
    expect(constantTimeEqualString('abc', 'abcd')).toBe(false)
  })
  it('rejects different strings', () => {
    expect(constantTimeEqualString('abc', 'abd')).toBe(false)
  })
})

describe('stripPasswordMaterial', () => {
  it('strips legacy plaintext + verifier fields and projects passwordProtected', () => {
    const r = stripPasswordMaterial({
      url: 'https://example.com/',
      slug: 'x',
      password: 'plain',
      passwordHash: 'aaa',
      passwordSalt: 'bbb',
      passwordAlgo: 'pbkdf2-sha256-v1',
    } as never)
    expect((r as { password?: string }).password).toBeUndefined()
    expect((r as { passwordHash?: string }).passwordHash).toBeUndefined()
    expect((r as { passwordSalt?: string }).passwordSalt).toBeUndefined()
    expect((r as { passwordAlgo?: string }).passwordAlgo).toBeUndefined()
    expect((r as { passwordProtected?: boolean }).passwordProtected).toBe(true)
  })

  it('does not project passwordProtected when no password set', () => {
    const r = stripPasswordMaterial({ url: 'https://example.com/', slug: 'x' } as never)
    expect((r as { passwordProtected?: boolean }).passwordProtected).toBeUndefined()
  })
})
