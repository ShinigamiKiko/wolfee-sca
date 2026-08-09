import { useEffect, useState, useCallback, useRef } from 'react'
import { fetchTriage, removeTriage } from '../../lib/api'
import TriageTab from '../Vulns/TriageTab'
import '../Vulns/_triage.scss'
import { useAsyncAction } from '../../hooks/useAsyncAction'

export default function TriageView({ projectId, projectUuid, store, auth }) {
  const [localTriaged, setLocalTriaged] = useState([])
  const [err, setErr] = useState(null)

  const triaged = store?.triageByProject?.[projectId] || localTriaged
  const storeRef = useRef(store)
  storeRef.current = store
  const projectIdRef = useRef(projectId)
  projectIdRef.current = projectId
  const setTriaged = useCallback((updater) => {
    if (typeof updater === 'function') {
      setLocalTriaged(prev => updater(storeRef.current?.triageByProject?.[projectIdRef.current] || prev))
    } else {
      setLocalTriaged(updater)
    }
  }, [])

  useEffect(() => {
    if (!projectUuid) return
    let cancelled = false
    fetchTriage(projectUuid).then(entries => {
      if (cancelled) return
      setTriaged(entries || [])
      if (store?.syncTriageForProject && projectId) store.syncTriageForProject(projectId, entries || [])
    }).catch(() => {})
    return () => { cancelled = true }
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [projectUuid])

  const removeAction = useCallback(async ({ vulnId, pkg, ver }) => {
    await removeTriage(projectUuid, vulnId, pkg, ver)
    setTriaged(prev => {
      const next = prev.filter(e => !(e.vulnId?.toUpperCase() === vulnId?.toUpperCase() && e.pkg === pkg && e.ver === ver))
      if (store?.syncTriageForProject && projectId) store.syncTriageForProject(projectId, next)
      return next
    })
  }, [projectUuid, projectId, store])
  const { run: runRemove, pending: removing } = useAsyncAction(removeAction)

  return (
    <div>
      {err && (
        <div style={{ marginBottom: 12, padding: '8px 12px', borderRadius: 8, background: 'rgba(224,40,74,.08)', border: '1px solid rgba(224,40,74,.2)', fontSize: 12, color: 'var(--crit)', display: 'flex', justifyContent: 'space-between' }}>
          {err}
          <button onClick={() => setErr(null)} style={{ border: 'none', background: 'none', cursor: 'pointer', color: 'var(--crit)', fontSize: 14 }}>✕</button>
        </div>
      )}
      <TriageTab entries={triaged} canRemove={auth?.can?.('VULNERABILITY_ANALYSIS')} removing={removing} onRemove={entry => runRemove(entry).catch(e => setErr(e.message))} />
    </div>
  )
}
