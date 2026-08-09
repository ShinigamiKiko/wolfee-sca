import { useCallback, useState } from 'react'

export function useAsyncAction(action) {
  const [pending, setPending] = useState(false)
  const [error, setError] = useState(null)

  const run = useCallback(async (...args) => {
    if (pending) return null
    setPending(true)
    setError(null)
    try {
      return await action(...args)
    } catch (err) {
      setError(err)
      throw err
    } finally {
      setPending(false)
    }
  }, [action, pending])

  return { run, pending, error, clearError: () => setError(null) }
}
