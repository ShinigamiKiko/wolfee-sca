
const cfg = (typeof window !== 'undefined' && window.WOLFEE_CONFIG) || {}
const apiBase   = (cfg.apiBase   || '').replace(/\/+$/, '')

if (apiBase) {
  const original = window.fetch.bind(window)

  const rewrite = (url) => {
    if (typeof url !== 'string') return url
    if (/^https?:\/\//i.test(url)) return url
    if (apiBase && (url.startsWith('/api/') || url.startsWith('/health'))) {
      return apiBase + url
    }
    return url
  }

  window.fetch = (input, init) => {
    if (typeof input === 'string') return original(rewrite(input), init)
    if (input instanceof Request) {
      const next = rewrite(input.url)
      if (next !== input.url) return original(new Request(next, input), init)
    }
    return original(input, init)
  }
}

export const wolfeeRuntimeConfig = { apiBase }
