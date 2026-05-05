defineRouteMeta({
  openAPI: {
    description: 'Invalidate the current session cookie',
    security: [{ bearerAuth: [] }],
  },
})

export default eventHandler(async (event) => {
  const sid = getCookie(event, 'sink_session')
  const { cloudflare } = event.context
  if (sid && cloudflare?.env?.KV) {
    try {
      await cloudflare.env.KV.delete(`session:${sid}`)
    }
    catch (err) {
      console.warn('[logout] failed to delete session record:', err)
    }
  }
  setCookie(event, 'sink_session', '', {
    httpOnly: true,
    secure: true,
    sameSite: 'strict',
    path: '/',
    maxAge: 0,
  })
  return { ok: true }
})
