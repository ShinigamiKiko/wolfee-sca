import { useEffect, useState } from 'react'
import { adminListApiKeys, adminCreateApiKey, adminDeleteApiKey } from '../../lib/api'
import ActionButton from '../../components/ActionButton'
import ConfirmDialog from '../../components/ConfirmDialog'

export default function ApiKeysTab({ teams }) {
  const [keys, setKeys] = useState(null)
  const [teamId, setTeamId] = useState('')
  const [comment, setComment] = useState('')
  const [created, setCreated] = useState(null)
  const [copied, setCopied] = useState(false)
  const [err, setErr] = useState('')
  const [busy, setBusy] = useState(false)
  const [revokeTarget, setRevokeTarget] = useState(null)
  const [revokeBusy, setRevokeBusy] = useState(false)

  const load = () => {
    adminListApiKeys()
      .then(setKeys)
      .catch(ex => { setKeys([]); setErr(ex.message) })
  }
  useEffect(load, [])

  const create = async () => {
    setBusy(true)
    try {
      const k = await adminCreateApiKey(Number(teamId), comment)
      setCreated(k)
      setCopied(false)
      setComment('')
      setErr('')
      load()
    } catch (ex) {
      setErr(ex.message)
    } finally {
      setBusy(false)
    }
  }

  const remove = async () => {
    if (!revokeTarget) return
    setRevokeBusy(true)
    try {
      await adminDeleteApiKey(revokeTarget.id)
      setRevokeTarget(null)
      load()
    } catch (ex) {
      setErr(ex.message)
    } finally {
      setRevokeBusy(false)
    }
  }

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(created.key)
      setCopied(true)
    } catch {  }
  }

  if (keys === null) return <div className="admin-loading">Loading API keys…</div>

  return (
    <div>
      {err && <div className="login-err">{err}</div>}

      <div className="admin-toolbar">
        <select className="modal-input admin-toolbar__select" value={teamId} onChange={e => setTeamId(e.target.value)}>
          <option value="">Select team…</option>
          {teams.map(t => <option key={t.id} value={t.id}>{t.name}</option>)}
        </select>
        <input
          className="modal-input admin-toolbar__input"
          placeholder="Comment (e.g. github-actions)"
          value={comment}
          onChange={e => setComment(e.target.value)}
        />
        <ActionButton className="btn btn-accent" loading={busy} disabled={!teamId} onClick={create}>+ Generate key</ActionButton>
      </div>

      {created && (
        <div className="admin-keyreveal">
          <div className="admin-keyreveal__title">
            API key created for <b>{created.teamName}</b> — copy it now, it will not be shown again.
          </div>
          <div className="admin-keyreveal__row">
            <code className="admin-keyreveal__key">{created.key}</code>
            <button className="btn btn-outline" onClick={copy}>{copied ? '✓ Copied' : 'Copy'}</button>
            <button className="btn btn-outline" onClick={() => setCreated(null)}>Dismiss</button>
          </div>
          <div className="admin-dim">Use it as the <code>X-Api-Key</code> header.</div>
        </div>
      )}

      <div className="proj-list admin-table">
        <div className="admin-row admin-row--keys">
          <span>Key</span><span>Team</span><span>Comment</span><span>Last used</span><span></span>
        </div>
        {keys.length === 0 && <div className="admin-empty">No API keys yet</div>}
        {keys.map(k => (
          <div key={k.id} className="admin-row admin-row--keys">
            <span className="admin-mono">{k.prefix}…</span>
            <span className="admin-dim">{k.teamName || k.teamId}</span>
            <span className="admin-dim">{k.comment || '—'}</span>
            <span className="admin-dim">{k.lastUsed ? new Date(k.lastUsed).toLocaleString() : 'never'}</span>
            <span><ActionButton className="btn btn-danger" onClick={() => setRevokeTarget(k)}>Revoke</ActionButton></span>
          </div>
        ))}
      </div>
      <ConfirmDialog
        open={Boolean(revokeTarget)}
        title="Revoke API key?"
        message={revokeTarget ? `Revoke ${revokeTarget.prefix}…? CI jobs using it will start failing.` : ''}
        confirmLabel="Revoke key"
        danger
        busy={revokeBusy}
        onCancel={() => { if (!revokeBusy) setRevokeTarget(null) }}
        onConfirm={remove}
      />
    </div>
  )
}
