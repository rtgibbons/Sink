// Auth state for the dashboard.
//
// - The session cookie (`sink_session`) is the primary auth credential. It is
//   HttpOnly and not readable from JS — we only retain a CSRF token in
//   sessionStorage so we can pass it on state-changing requests.
// - The bearer token (`SinkSiteToken`) is kept as a fallback for environments
//   that do not support cookies (CLI users invoking the dashboard route, some
//   embedded contexts). The dashboard does NOT save the bearer token until
//   the server has verified it.

const TOKEN_KEY = 'SinkSiteToken'
const CSRF_KEY = 'SinkCsrfToken'

export function useAuthToken() {
  function getToken() {
    if (import.meta.client) {
      return localStorage.getItem(TOKEN_KEY)
    }
    return null
  }

  function setToken(token: string) {
    if (import.meta.client) {
      localStorage.setItem(TOKEN_KEY, token)
    }
  }

  function removeToken() {
    if (import.meta.client) {
      localStorage.removeItem(TOKEN_KEY)
    }
  }

  function getCsrf() {
    if (import.meta.client) {
      return sessionStorage.getItem(CSRF_KEY)
    }
    return null
  }

  function setSession(csrf: string) {
    if (import.meta.client) {
      sessionStorage.setItem(CSRF_KEY, csrf)
    }
  }

  function clearSession() {
    if (import.meta.client) {
      sessionStorage.removeItem(CSRF_KEY)
    }
  }

  return { getToken, setToken, removeToken, getCsrf, setSession, clearSession }
}
