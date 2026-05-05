import process from 'node:process'
import tailwindcss from '@tailwindcss/vite'
import { currentLocales } from './i18n/i18n'

// Resolve the site token. NUXT_SITE_TOKEN is the only acceptable production
// value and must be provided at runtime via `wrangler secret put`. Build /
// type-check / preview environments fall back to a sentinel placeholder so
// the build does not bake a real token into artifacts. The auth middleware
// rejects the placeholder at request time when NODE_ENV=production.
const SITE_TOKEN_PLACEHOLDER = '__nuxt_site_token_required__'
function resolveSiteToken(): string {
  const explicit = process.env.NUXT_SITE_TOKEN
  if (explicit && explicit.length >= 8)
    return explicit
  if (process.env.NODE_ENV === 'production') {
    console.warn('[nuxt.config] NUXT_SITE_TOKEN missing at config-load time; runtime auth will fail closed until a Workers secret is bound.')
    return SITE_TOKEN_PLACEHOLDER
  }
  console.warn('[nuxt.config] NUXT_SITE_TOKEN is unset; generating a session-only random token (DEV ONLY).')
  return crypto.randomUUID()
}

// https://nuxt.com/docs/api/configuration/nuxt-config
export default defineNuxtConfig({
  extends: ['./layers/dashboard'],
  modules: [
    '@nuxtjs/color-mode',
    '@nuxtjs/i18n',
    '@nuxt/eslint',
    '@pinia/nuxt',
    '@vueuse/motion/nuxt',
    'shadcn-nuxt',
  ],
  devtools: { enabled: true },
  css: ['@/assets/css/tailwind.css'],
  colorMode: {
    classSuffix: '',
  },
  runtimeConfig: {
    siteToken: resolveSiteToken(),
    redirectStatusCode: '301',
    linkCacheTtl: 60,
    redirectWithQuery: false,
    homeURL: '',
    cfAccountId: '',
    cfApiToken: '',
    dataset: 'sink',
    aiModel: '@cf/qwen/qwen3-30b-a3b-fp8',
    aiPrompt: `You are a URL shortening assistant, please shorten the URL provided by the user into a SLUG. The SLUG information should be derived from the URL and page content (if provided). Do not make any assumptions beyond the given information. A SLUG is human-readable and should not exceed three words and can be validated using regular expressions {slugRegex} . Only the best one is returned, the format must be JSON reference {"slug": "example-slug"}`,
    caseSensitive: false,
    listQueryLimit: 500,
    disableBotAccessLog: false,
    disableAutoBackup: false,
    notFoundRedirect: '',
    safeBrowsingDoh: '', // Set to DoH URL to enable auto-detection, e.g. https://family.cloudflare-dns.com/dns-query
    public: {
      previewMode: '',
      slugDefaultLength: '6',
      kvBatchLimit: '50',
    },
  },
  routeRules: {
    '/': {
      prerender: true,
    },
    '/api/**': {
      cors: process.env.NUXT_API_CORS === 'true',
    },
    '/sphere.bin': {
      headers: { 'Cache-Control': 'public, max-age=2592000, immutable' },
    },
    '/*.json': {
      headers: { 'Cache-Control': 'public, max-age=2592000, immutable' },
    },
    '/*.geojson': {
      headers: { 'Cache-Control': 'public, max-age=2592000, immutable' },
    },
  },
  experimental: {
    enforceModuleCompatibility: true,
  },
  typescript: {
    tsConfig: {
      compilerOptions: {
        types: ['vite/client'],
      },
    },
  },
  compatibilityDate: 'latest',
  nitro: {
    preset: !import.meta.env.CI ? 'cloudflare-module' : undefined,
    experimental: {
      openAPI: true,
    },
    timing: true,
    openAPI: {
      // Public OpenAPI docs are gated. Set NUXT_OPENAPI_RUNTIME=true to
      // expose runtime docs (which are then guarded by admin auth via
      // server/middleware/3.docs-auth.ts).
      production: process.env.NUXT_OPENAPI_RUNTIME === 'true' ? 'runtime' : false,
      meta: {
        title: 'Sink API',
        description: 'A Simple / Speedy / Secure Link Shortener with Analytics, 100% run on Cloudflare.',
      },
      route: '/_docs/openapi.json',
      ui: {
        scalar: {
          route: '/_docs/scalar',
        },
        swagger: {
          route: '/_docs/swagger',
        },
      },
    },
  },
  vite: {
    plugins: [
      tailwindcss(),
    ],
    worker: {
      format: 'es',
    },
  },
  eslint: {
    config: {
      standalone: false,
    },
  },
  i18n: {
    locales: currentLocales,
    compilation: {
      strictMessage: false,
      escapeHtml: true,
    },
    strategy: 'no_prefix',
    detectBrowserLanguage: {
      useCookie: true,
      cookieKey: 'sink_i18n_redirected',
      redirectOn: 'root',
    },
    baseUrl: '/',
    defaultLocale: 'en-US',
  },
  shadcn: {
    /**
     * Prefix for all the imported component
     */
    prefix: '',
    /**
     * Directory that the component lives in.
     * @default "./components/ui"
     */
    componentDir: './app/components/ui',
  },
})
