# Security Remediation — Audit 2026-05

This document tracks the implementation of the security audit remediation plan
from `/tmp/claude_code_output.md` (audit source: `local_audit/docs/codex/security_best_practices_report.md`).

**Umbrella branch:** `security/audit-2026-05-remediation`
**Audit baseline commit:** `860bdaf` (master)

## Findings & Status

| ID  | Severity | Title                              | Status                                                                                  |
| --- | -------- | ---------------------------------- | --------------------------------------------------------------------------------------- |
| 001 | Critical | AI fetch header leak + SSRF        | implemented                                                                             |
| 002 | High     | URL scheme allowlist               | implemented                                                                             |
| 003 | High     | Link password verifiers (PBKDF2)   | implemented                                                                             |
| 004 | High     | Admin token handling               | implemented                                                                             |
| 005 | Medium   | Upload MIME validation + nosniff   | implemented                                                                             |
| 006 | Medium   | OpenAPI docs gating                | implemented                                                                             |
| 007 | Medium   | Global security headers + CSP      | implemented                                                                             |
| 008 | Medium   | Analytics/log query caps           | implemented                                                                             |
| 009 | High     | Dependency audit gate              | implemented (CI gate added; deps left at known-good versions to avoid breaking changes) |
| 010 | Medium   | Issue assistant workflow hardening | implemented                                                                             |

## Required Operational Steps Post-Deploy

### 1. Rotate `NUXT_SITE_TOKEN`

The audit-001 finding (AI fetch header forwarding) means any `NUXT_SITE_TOKEN`
present in production prior to this fix must be considered exposed. Rotate it
in every environment that processed AI slug-generation requests against
external URLs.

```sh
# Generate a new high-entropy token
openssl rand -hex 32
# Inject as a Wrangler runtime secret (NOT a build-time env var)
wrangler secret put NUXT_SITE_TOKEN
```

`NUXT_SITE_TOKEN` ownership: treat as the application's admin/runtime secret.
The production deployer (whoever runs `wrangler deploy`) is responsible for
rotation. Rotate at least quarterly and on every suspected exposure.

### 2. KV scheme audit (audit-002 follow-up)

After deploy, run the report-only KV audit script to surface any pre-existing
records with non-`http(s)` URLs:

```sh
node scripts/audit-kv-schemes.mjs
```

The script is report-only by default. Pass `--apply` (and review output first)
to delete affected records.

### 3. Password lazy-migration (audit-003 follow-up)

Existing links that were created with a plaintext `password` will be lazily
migrated to PBKDF2 hashes on the next successful password verification (the
record is rewritten with `passwordHash`/`passwordSalt`/`passwordAlgo` and the
plaintext field is removed). Until that migration occurs, exports/list
responses still strip the legacy plaintext field, so plaintext leakage stops
at deploy time.

If you want to force-migrate aggressively (clearing all unverified plaintext
passwords, requiring admin reset), run `scripts/rehash-link-passwords.mjs --clear`.
Default behavior is no-op.

### 4. Source maps

Production source maps are now disabled in `wrangler.jsonc`
(`upload_source_maps: false`). If you need them for observability, flip back
only after confirming no secrets are baked into the bundle (Phase 4 ensures
the runtime token is provided via Workers Secrets at runtime, not at build).

### 5. OpenAPI docs

`/_docs/**` is now gated by an env flag. Set `NUXT_OPENAPI_RUNTIME=true` only
in environments that need it. When enabled, docs require admin auth.

## Rollback

Each phase is reversible by reverting its commits. No destructive KV migrations
run automatically. The password schema change is forward-compatible with legacy
records (dual-read).

## Test/Verify

- `pnpm vitest run` — automated checks
- `pnpm types:check` — type safety
- `pnpm build` — output bundles
- `pnpm audit --prod --audit-level=high` — runtime advisories (CI gate)

## Phase 9 Notes — Dependency Audit

Baseline against this branch (umbrella commit, before any deps bumped):

- `pnpm audit --prod --audit-level=high` → **no findings** (clean).
- `pnpm audit --audit-level=high` → 43 high + 1 critical, all in **dev**
  toolchain transitive paths (notably `@nuxt/devtools` → `simple-git`,
  `@babel/runtime`, `brace-expansion`, etc.). These do not ship to the
  Cloudflare Worker runtime.

The CI gate (`.github/workflows/security-audit.yml`) hard-fails the build on
prod high/critical advisories and only _reports_ dev findings. Bumping the
entire dev toolchain (Nuxt 4 minor, devtools, vue-tsc, vite) is outside the
safe scope of this remediation pass — those upgrades require their own
regression cycle and are tracked separately. The CI gate guarantees that any
advisory which does reach a production-shipped dependency will fail future
PRs.

## Known Issues / Pre-existing

- Vitest pool requires Cloudflare Workers runtime (`@cloudflare/vitest-pool-workers`),
  which depends on the local environment supporting wrangler. Some CI environments
  may lack the necessary egress to bootstrap workerd; document accordingly.
- Node 22+ is recommended (per `package.json#engines`). CI must use Node 22.
