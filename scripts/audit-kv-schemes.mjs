#!/usr/bin/env node
// Report-only audit of KV link records for non-http(s) URL schemes.
//
// Usage:
//   node scripts/audit-kv-schemes.mjs                # report only (default)
//   node scripts/audit-kv-schemes.mjs --apply        # delete violating records
//
// Requires `wrangler` CLI on PATH and the same wrangler.jsonc context as the
// production worker. This script invokes `wrangler kv:key list` and
// `wrangler kv:key get` rather than calling the worker, so it can be run
// against any environment with KV access. Pass `--namespace-id` or rely on
// the binding configured in wrangler.jsonc (`KV`).

import { execFileSync } from 'node:child_process'
import process from 'node:process'

const APPLY = process.argv.includes('--apply')
const NAMESPACE_BINDING = 'KV'

function isHttpsLike(value) {
  if (typeof value !== 'string')
    return true // skip undefined fields
  try {
    const u = new URL(value)
    return u.protocol === 'http:' || u.protocol === 'https:'
  }
  catch {
    return false
  }
}

function wrangler(args) {
  return execFileSync('wrangler', args, { encoding: 'utf-8', maxBuffer: 64 * 1024 * 1024 })
}

function listKeys() {
  const out = wrangler(['kv:key', 'list', '--binding', NAMESPACE_BINDING, '--prefix', 'link:'])
  return JSON.parse(out)
}

function getKey(name) {
  return wrangler(['kv:key', 'get', '--binding', NAMESPACE_BINDING, name])
}

function deleteKey(name) {
  wrangler(['kv:key', 'delete', '--binding', NAMESPACE_BINDING, name])
}

const violations = []
const keys = listKeys()
console.log(`[audit-kv-schemes] scanning ${keys.length} link:* keys...`)

for (const k of keys) {
  let value
  try {
    value = JSON.parse(getKey(k.name))
  }
  catch (err) {
    console.warn(`[audit-kv-schemes] skip ${k.name}: ${err.message}`)
    continue
  }
  const fields = ['url', 'apple', 'google']
  const bad = fields.filter(f => value[f] !== undefined && !isHttpsLike(value[f]))
  if (bad.length > 0) {
    violations.push({ name: k.name, fields: bad, snapshot: { url: value.url, apple: value.apple, google: value.google } })
  }
}

console.log(`\n[audit-kv-schemes] ${violations.length} violating records:`)
for (const v of violations) {
  console.log(`  ${v.name}: bad=${v.fields.join(',')} ${JSON.stringify(v.snapshot)}`)
}

if (!APPLY) {
  console.log('\nReport-only. Re-run with --apply to delete the records above.')
  process.exit(0)
}

console.log('\n--apply specified. Deleting violations...')
for (const v of violations) {
  try {
    deleteKey(v.name)
    console.log(`  deleted ${v.name}`)
  }
  catch (err) {
    console.error(`  failed to delete ${v.name}: ${err.message}`)
  }
}
