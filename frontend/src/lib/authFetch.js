
export function getToken() { return 'cookie' }
export function setToken() {}
export function clearToken() {}

function csrfToken() {
  const match = document.cookie.match(/(?:^|; )wolfee\.csrf=([^;]*)/)
  return match ? decodeURIComponent(match[1]) : ''
}

const original = window.fetch.bind(window)

window.fetch = async (input, init) => {
  const url = typeof input === 'string' ? input : (input && input.url) || ''
  const isApi = typeof url === 'string' && url.startsWith('/api/')
  const isLogin = isApi && url.startsWith('/api/v1/auth/login')

  if (isApi) {
    init = { ...(init || {}), credentials: 'include' }
    const headers = new Headers(init.headers || (input instanceof Request ? input.headers : undefined))
    const method = (init.method || (input instanceof Request ? input.method : 'GET')).toUpperCase()
    if (!isLogin && !['GET', 'HEAD', 'OPTIONS'].includes(method)) {
      const token = csrfToken()
      if (token) headers.set('X-CSRF-Token', token)
    }
    init.headers = headers
  }

  const res = await original(input, init)

  if (isApi && !isLogin && res.status === 401) {
    window.dispatchEvent(new CustomEvent('wolfee:unauthorized'))
  }
  return res
}
