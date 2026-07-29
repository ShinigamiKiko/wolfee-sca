
const TOKEN_KEY = 'wolfee.token'
const SESSION_TOKEN_KEY = 'wolfee.session-token'

export function getToken() {
  try { return localStorage.getItem(TOKEN_KEY) || sessionStorage.getItem(SESSION_TOKEN_KEY) || '' } catch { return '' }
}

export function setToken(t, remember = true) {
  try {
    localStorage.removeItem(TOKEN_KEY)
    sessionStorage.removeItem(SESSION_TOKEN_KEY)
    if (t) (remember ? localStorage : sessionStorage).setItem(remember ? TOKEN_KEY : SESSION_TOKEN_KEY, t)
  } catch {  }
}

export function clearToken() { setToken('', false) }

const original = window.fetch.bind(window)

window.fetch = async (input, init) => {
  const url = typeof input === 'string' ? input : (input && input.url) || ''
  const isApi = typeof url === 'string' && url.startsWith('/api/')
  const isLogin = isApi && url.startsWith('/api/v1/auth/login')

  if (isApi && !isLogin) {
    const token = getToken()
    if (token) {
      init = { ...(init || {}) }
      const headers = new Headers(init.headers || (input instanceof Request ? input.headers : undefined))
      if (!headers.has('Authorization') && !headers.has('X-Api-Key')) {
        headers.set('Authorization', `Bearer ${token}`)
      }
      init.headers = headers
    }
  }

  const res = await original(input, init)

  if (isApi && !isLogin && res.status === 401) {
    window.dispatchEvent(new CustomEvent('wolfee:unauthorized'))
  }
  return res
}
