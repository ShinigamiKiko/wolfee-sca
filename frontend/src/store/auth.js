import { useCallback, useEffect, useState } from 'react'
import { getToken, setToken, clearToken } from '../lib/authFetch'
import { login as apiLogin, fetchMe, changePassword as apiChangePassword } from '../lib/api'

export function useAuth() {
  const [user, setUser] = useState(null)
  const [loading, setLoading] = useState(() => !!getToken())
  const [forcePasswordChange, setForcePasswordChange] = useState(false)

  useEffect(() => {
    let cancelled = false
    if (!getToken()) { setLoading(false); return }
    fetchMe()
      .then(me => {
        if (cancelled) return
        setUser(me)
        setForcePasswordChange(!!me.forcePasswordChange)
      })
      .catch(() => { if (!cancelled) { clearToken(); setUser(null) } })
      .finally(() => { if (!cancelled) setLoading(false) })
    return () => { cancelled = true }
  }, [])

  useEffect(() => {
    const onUnauthorized = () => {
      clearToken()
      setUser(null)
      setForcePasswordChange(false)
    }
    window.addEventListener('wolfee:unauthorized', onUnauthorized)
    return () => window.removeEventListener('wolfee:unauthorized', onUnauthorized)
  }, [])

  const login = useCallback(async (username, password, remember = true) => {
    const res = await apiLogin(username, password)
    setToken()
    setUser(res.user)
    setForcePasswordChange(!!res.forcePasswordChange)
    return res
  }, [])

  const logout = useCallback(() => {
    fetch('/api/v1/auth/logout', { method: 'POST', credentials: 'include' })
      .finally(() => { clearToken(); window.location.href = '/' })
  }, [])

  const changePassword = useCallback(async (current, next) => {
    await apiChangePassword(current, next)
    setForcePasswordChange(false)
    setUser(u => (u ? { ...u, forcePasswordChange: false } : u))
  }, [])

  const can = useCallback(perm => !!user?.permissions?.includes(perm), [user])

  return { user, loading, forcePasswordChange, login, logout, changePassword, can }
}
