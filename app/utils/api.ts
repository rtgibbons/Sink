import type { NitroFetchOptions, NitroFetchRequest } from 'nitropack'
import { navigateTo } from '#imports'
import { defu } from 'defu'
import { useAuthToken } from '@/composables/useAuthToken'

type APIOptions = Omit<NitroFetchOptions<NitroFetchRequest>, 'headers'> & {
  headers?: Record<string, string>
}

const STATE_CHANGING = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])

export function useAPI<T = unknown>(api: string, options?: APIOptions): Promise<T> {
  const { getToken, getCsrf, removeToken, clearSession } = useAuthToken()

  // Prefer the HttpOnly session cookie (sent automatically). Bearer is kept
  // for clients that do not have a session.
  const baseHeaders: Record<string, string> = {}
  const token = getToken()
  if (token)
    baseHeaders.Authorization = `Bearer ${token}`

  const method = (options?.method ?? 'GET').toString().toUpperCase()
  if (STATE_CHANGING.has(method)) {
    const csrf = getCsrf()
    if (csrf)
      baseHeaders['x-csrf-token'] = csrf
  }

  const mergedOptions = defu(options || {}, {
    headers: baseHeaders,
    credentials: 'same-origin',
  }) as NitroFetchOptions<NitroFetchRequest>

  return $fetch<T>(api, mergedOptions).catch((error) => {
    if (error?.status === 401) {
      removeToken()
      clearSession()
      navigateTo('/dashboard/login')
    }
    return Promise.reject(error)
  }) as Promise<T>
}
