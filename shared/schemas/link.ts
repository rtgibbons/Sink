import { customAlphabet } from 'nanoid'
import { z } from 'zod'

const { slugRegex } = useAppConfig()

const slugDefaultLength = +useRuntimeConfig().public.slugDefaultLength

export const nanoid = (length: number = slugDefaultLength) => customAlphabet('23456789abcdefghjkmnpqrstuvwxyz', length)

// Allow only http(s) URL targets for redirect destinations and platform-specific
// override URLs. Prior versions accepted any RFC-3986 URI (including
// `javascript:`, `data:`, `file:`), which the redirect middleware then served
// via sendRedirect/template injection.
export const WebUrlSchema = z.string().trim().max(2048).superRefine((value, ctx) => {
  let parsed: URL
  try {
    parsed = new URL(value)
  }
  catch {
    ctx.addIssue({ code: z.ZodIssueCode.custom, message: 'Invalid URL' })
    return
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    ctx.addIssue({ code: z.ZodIssueCode.custom, message: 'Only http(s) URLs are allowed' })
  }
})

export function isWebUrl(value: unknown): value is string {
  return WebUrlSchema.safeParse(value).success
}

// Persisted password verifier fields. Stored on the KV record; never
// returned to clients (see stripPasswordMaterial).
const passwordVerifierFields = {
  passwordHash: z.string().trim().max(256).optional(),
  passwordSalt: z.string().trim().max(128).optional(),
  passwordAlgo: z.literal('pbkdf2-sha256-v1').optional(),
}

export const LinkSchema = z.object({
  id: z.string().trim().max(26).default(nanoid(10)),
  url: WebUrlSchema,
  slug: z.string().trim().max(2048).regex(new RegExp(slugRegex)).default(nanoid()),
  comment: z.string().trim().max(2048).optional(),
  createdAt: z.number().int().safe().default(() => Math.floor(Date.now() / 1000)),
  updatedAt: z.number().int().safe().default(() => Math.floor(Date.now() / 1000)),
  expiration: z.number().int().safe().refine(expiration => expiration > Math.floor(Date.now() / 1000), {
    message: 'expiration must be greater than current time',
    path: ['expiration'],
  }).optional(),
  title: z.string().trim().max(256).optional(),
  description: z.string().trim().max(2048).optional(),
  image: z.string().trim().max(128).optional(),
  apple: WebUrlSchema.optional(),
  google: WebUrlSchema.optional(),
  cloaking: z.boolean().optional(),
  redirectWithQuery: z.boolean().optional(),
  // Plaintext password is accepted on INPUT only. Server hashes before persist.
  password: z.string().trim().min(1).max(128).optional(),
  unsafe: z.boolean().optional(),
  ...passwordVerifierFields,
})

export type Link = z.infer<typeof LinkSchema>

export interface ExportData {
  version: string
  exportedAt: string
  count: number
  links: Link[]
  cursor?: string
  list_complete: boolean
}
