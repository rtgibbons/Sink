// Link password hashing and signed continuation tokens.
//
// Storage format on the persisted Link record:
//   passwordAlgo: 'pbkdf2-sha256-v1'
//   passwordSalt: base64url-encoded 16-byte salt
//   passwordHash: base64url-encoded 32-byte derived key
//   password:     (legacy, stripped from new writes; verified once during migration)
//
// Rotation: bump algo identifier and add a verifier branch. The current code
// only knows pbkdf2-sha256-v1.

const PBKDF2_ITERATIONS = 100_000
const SALT_BYTES = 16
const KEY_BYTES = 32
const ALGO_V1 = 'pbkdf2-sha256-v1' as const

export type PasswordAlgo = typeof ALGO_V1

export interface PasswordVerifier {
  passwordAlgo: PasswordAlgo
  passwordSalt: string
  passwordHash: string
}

function toBase64Url(bytes: ArrayBuffer | Uint8Array): string {
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes)
  let s = ''
  for (let i = 0; i < u8.length; i++) s += String.fromCharCode(u8[i]!)
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

function fromBase64Url(s: string): Uint8Array {
  const pad = s.length % 4 === 0 ? '' : '='.repeat(4 - (s.length % 4))
  const b64 = s.replace(/-/g, '+').replace(/_/g, '/') + pad
  const bin = atob(b64)
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out
}

function constantTimeEqualBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length)
    return false
  let diff = 0
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!
  return diff === 0
}

export function constantTimeEqualString(a: string, b: string): boolean {
  const enc = new TextEncoder()
  const ab = enc.encode(a)
  const bb = enc.encode(b)
  return constantTimeEqualBytes(ab, bb)
}

async function pbkdf2Derive(plaintext: string, salt: Uint8Array): Promise<Uint8Array> {
  const baseKey = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(plaintext),
    { name: 'PBKDF2' },
    false,
    ['deriveBits'],
  )
  // Cast salt buffer to ArrayBuffer for the WebCrypto BufferSource constraint.
  const saltBuffer = salt.buffer.slice(salt.byteOffset, salt.byteOffset + salt.byteLength) as ArrayBuffer
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt: saltBuffer, iterations: PBKDF2_ITERATIONS },
    baseKey,
    KEY_BYTES * 8,
  )
  return new Uint8Array(bits)
}

export async function hashLinkPassword(plaintext: string): Promise<PasswordVerifier> {
  const salt = crypto.getRandomValues(new Uint8Array(SALT_BYTES))
  const derived = await pbkdf2Derive(plaintext, salt)
  return {
    passwordAlgo: ALGO_V1,
    passwordSalt: toBase64Url(salt),
    passwordHash: toBase64Url(derived),
  }
}

export async function verifyLinkPassword(plaintext: string, verifier: PasswordVerifier): Promise<boolean> {
  if (verifier.passwordAlgo !== ALGO_V1)
    return false
  let salt: Uint8Array
  let expected: Uint8Array
  try {
    salt = fromBase64Url(verifier.passwordSalt)
    expected = fromBase64Url(verifier.passwordHash)
  }
  catch {
    return false
  }
  const derived = await pbkdf2Derive(plaintext, salt)
  return constantTimeEqualBytes(derived, expected)
}

// ---------------------------------------------------------------------------
// Signed continuation token for the unsafe-warning redirect step.
// Replaces the prior pattern of round-tripping the plaintext password in a
// hidden form field.
// ---------------------------------------------------------------------------

const TOKEN_TTL_SECONDS = 5 * 60

async function hmacSha256(secret: string, data: string): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  )
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(data))
  return new Uint8Array(sig)
}

export async function issueConfirmToken(secret: string, slug: string, nowSec: number = Math.floor(Date.now() / 1000)): Promise<string> {
  const exp = nowSec + TOKEN_TTL_SECONDS
  const nonce = toBase64Url(crypto.getRandomValues(new Uint8Array(8)))
  const payload = `${slug}|${exp}|${nonce}`
  const sig = await hmacSha256(secret, payload)
  return `${exp}.${nonce}.${toBase64Url(sig)}`
}

export async function verifyConfirmToken(secret: string, slug: string, token: string, nowSec: number = Math.floor(Date.now() / 1000)): Promise<boolean> {
  if (!token || typeof token !== 'string')
    return false
  const parts = token.split('.')
  if (parts.length !== 3)
    return false
  const [expStr, nonce, sigB64] = parts
  const exp = Number(expStr)
  if (!Number.isFinite(exp) || exp < nowSec)
    return false
  const payload = `${slug}|${exp}|${nonce}`
  const expected = await hmacSha256(secret, payload)
  let provided: Uint8Array
  try {
    provided = fromBase64Url(sigB64!)
  }
  catch {
    return false
  }
  return constantTimeEqualBytes(expected, provided)
}

// ---------------------------------------------------------------------------
// Helpers for stripping password material from API responses / exports.
// ---------------------------------------------------------------------------

export interface LegacyPasswordRecord {
  password?: string
  passwordHash?: string
  passwordSalt?: string
  passwordAlgo?: string
}

export function stripPasswordMaterial<T extends LegacyPasswordRecord>(record: T): Omit<T, 'password' | 'passwordHash' | 'passwordSalt' | 'passwordAlgo'> & { passwordProtected?: boolean } {
  const protectedFlag = !!(record.password || record.passwordHash)
  // Remove all sensitive password fields; project a boolean flag so callers
  // can render UI hints without seeing the verifier.
  const { password: _p, passwordHash: _ph, passwordSalt: _ps, passwordAlgo: _pa, ...rest } = record
  void _p
  void _ph
  void _ps
  void _pa
  if (protectedFlag) {
    return { ...rest, passwordProtected: true }
  }
  return rest
}
