#!/usr/bin/env node
// Sweep KV for legacy plaintext-password link records.
//
// Default behavior: dry-run report only.
// `--clear` flag: forcibly clear plaintext passwords (admin must re-issue them
//                 via /api/link/edit). Use only when you need to guarantee no
//                 record retains plaintext, accepting that protected links lose
//                 their password until re-set. Lazy migration on
//                 successful verify is the preferred path; `--clear` is the
//                 hard cut-over.
//
// We cannot rehash without the plaintext password — PBKDF2 is one-way — so the
// only options are (a) wait for the next legitimate visit and lazy-migrate
// (default, in-app), or (b) hard-clear here.

import { execFileSync } from 'node:child_process'
import process from 'node:process'

const CLEAR = process.argv.includes('--clear')
const NAMESPACE_BINDING = 'KV'

function wrangler(args) {
  return execFileSync('wrangler', args, { encoding: 'utf-8', maxBuffer: 64 * 1024 * 1024 })
}

const keys = JSON.parse(wrangler(['kv:key', 'list', '--binding', NAMESPACE_BINDING, '--prefix', 'link:']))
console.log(`[rehash-link-passwords] scanning ${keys.length} link:* keys...`)

let plaintext = 0
let cleared = 0
for (const k of keys) {
  let raw
  try {
    raw = wrangler(['kv:key', 'get', '--binding', NAMESPACE_BINDING, k.name])
  }
  catch (err) {
    console.warn(`  skip ${k.name}: ${err.message}`)
    continue
  }
  let value
  try {
    value = JSON.parse(raw)
  }
  catch {
    continue
  }
  if (typeof value.password === 'string' && value.password.length > 0 && !value.passwordHash) {
    plaintext++
    if (CLEAR) {
      delete value.password
      try {
        wrangler(['kv:key', 'put', '--binding', NAMESPACE_BINDING, k.name, JSON.stringify(value)])
        cleared++
        console.log(`  cleared password from ${k.name}`)
      }
      catch (err) {
        console.error(`  failed to clear ${k.name}: ${err.message}`)
      }
    }
    else {
      console.log(`  ${k.name}: legacy plaintext password (${value.password.length} chars)`)
    }
  }
}

console.log(`\n[rehash-link-passwords] ${plaintext} legacy records found, ${cleared} cleared.`)
if (!CLEAR && plaintext > 0) {
  console.log('Re-run with --clear to drop the plaintext (admin must re-set passwords afterwards).')
}
