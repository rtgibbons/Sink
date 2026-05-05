import { describe, expect, it } from 'vitest'
import { fetchWithAuth } from '../utils'

describe('/api/link/ai SSRF guards', () => {
  it('rejects javascript: URLs', async () => {
    const response = await fetchWithAuth(`/api/link/ai?url=${encodeURIComponent('javascript:alert(1)')}`)
    expect(response.status).toBe(400)
  })

  it('rejects loopback hostnames', async () => {
    const response = await fetchWithAuth(`/api/link/ai?url=${encodeURIComponent('http://127.0.0.1/')}`)
    expect(response.status).toBe(400)
  })

  it('rejects link-local IPs (cloud metadata)', async () => {
    const response = await fetchWithAuth(`/api/link/ai?url=${encodeURIComponent('http://169.254.169.254/latest/meta-data/')}`)
    expect(response.status).toBe(400)
  })

  it('rejects RFC1918 private IPs', async () => {
    const response = await fetchWithAuth(`/api/link/ai?url=${encodeURIComponent('http://10.0.0.1/')}`)
    expect(response.status).toBe(400)
  })

  it('rejects localhost hostname', async () => {
    const response = await fetchWithAuth(`/api/link/ai?url=${encodeURIComponent('http://localhost:8080/')}`)
    expect(response.status).toBe(400)
  })

  it('rejects bare hostnames without dots', async () => {
    const response = await fetchWithAuth(`/api/link/ai?url=${encodeURIComponent('http://intranet/')}`)
    expect(response.status).toBe(400)
  })
})
