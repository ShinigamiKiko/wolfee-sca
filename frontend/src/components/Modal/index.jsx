import { useState, useEffect, useRef } from 'react'

export default function Modal({ open, onClose, onCreate }) {
  const [name, setName] = useState('')
  const [err, setErr] = useState('')
  const ref = useRef(null)

  useEffect(() => {
    if (open) { setName(''); setErr(''); setTimeout(() => ref.current?.focus(), 80) }
  }, [open])

  const submit = () => {
    if (!name.trim()) return
    const created = onCreate(name.trim())
    if (!created) {
      setErr('Введите другое имя проект существует')
      return
    }
    onClose()
  }

  if (!open) return null
  return (
    <div className="modal-overlay" onClick={e => e.target === e.currentTarget && onClose()}>
      <div className="modal">
        <div className="modal-title">New project</div>
        <div className="modal-sub">Enter a name. Upload SBOM inside the project after creation.</div>
        <div className="modal-label">Project name</div>
        <input
          ref={ref}
          className="modal-input"
          value={name}
          onChange={e => { setName(e.target.value); if (err) setErr('') }}
          onKeyDown={e => e.key === 'Enter' && submit()}
          placeholder="e.g. backend-api"
          style={err ? { borderColor: 'var(--crit)' } : {}}
        />
        {err && <div style={{ marginTop: 8, fontSize: 12, color: 'var(--crit)' }}>{err}</div>}
        <div className="modal-acts">
          <button className="btn-cancel" onClick={onClose}>Cancel</button>
          <button className="btn-create" onClick={submit}>Create →</button>
        </div>
      </div>
    </div>
  )
}
