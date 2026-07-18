import { useState } from 'react'
import { primaryVulnId } from './helpers'


export default function TriageModal({ vuln, pkg, onClose, onSave }) {
  const [state,   setState]  = useState('fp')
  const [expiry,  setExpiry] = useState('30')
  const [reason,  setReason] = useState('')
  const [err,     setErr]    = useState(false)

  const id  = primaryVulnId(vuln)
  const pkgLabel = `${pkg.pkg}@${pkg.ver}`

  const save = () => {
    if (!reason.trim()) { setErr(true); return }
    let expiresAt = null
    if (state === 'ignore' && expiry) {
      expiresAt = new Date(Date.now() + parseInt(expiry) * 86400000)
        .toISOString().split('T')[0]
    }
    onSave({
      vulnId:  id,
      note:    reason.trim(),
      action:  state,
      expires: expiresAt,
    })
  }

  const onOverlay = e => { if (e.target === e.currentTarget) onClose() }

  return (
    <div className="modal-overlay" onClick={onOverlay}>
      <div className="modal triage-modal">

        <div className="modal-title">Triage vulnerability</div>
        <div className="modal-sub">
          <span style={{fontFamily:'var(--mono)',fontSize:11,fontWeight:700,color:'var(--accent)'}}>{id}</span>
          &nbsp;in&nbsp;
          <span style={{fontFamily:'var(--mono)',fontSize:11,fontWeight:700}}>{pkgLabel}</span>
        </div>

        <div className="triage-modal__state-row">
          {[
            { val:'fp',     title:'False positive',    desc:'Not actually vulnerable' },
            { val:'ignore', title:'Temporary ignore',  desc:'Accept risk for a period' },
          ].map(opt => (
            <button
              key={opt.val}
              className={`triage-modal__state-btn${state === opt.val ? ' triage-modal__state-btn--active' : ''}`}
              onClick={() => setState(opt.val)}
            >
              <div className="triage-modal__state-title">{opt.title}</div>
              <div className="triage-modal__state-desc">{opt.desc}</div>
            </button>
          ))}
        </div>

        {state === 'ignore' && (
          <div className="triage-modal__exp-row">
            <div className="modal-label">Expires in</div>
            <div className="triage-modal__exp-btns">
              {[['7','7 days'],['30','30 days'],['90','90 days'],['','No expiry']].map(([val, label]) => (
                <button
                  key={val}
                  className={`triage-modal__exp-btn${expiry === val ? ' triage-modal__exp-btn--active' : ''}`}
                  onClick={() => setExpiry(val)}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>
        )}

        <div style={{marginBottom:6}}>
          <div className="modal-label">
            Reason <span style={{color:'var(--crit)'}}>*</span>
          </div>
          <textarea
            className={`modal-input triage-modal__textarea${err ? ' triage-modal__textarea--error' : ''}`}
            value={reason}
            onChange={e => { setReason(e.target.value); setErr(false) }}
            placeholder="Why is this not a risk? (required)"
          />
          {err && <div className="triage-modal__err">Reason is required</div>}
        </div>

        <div className="modal-acts">
          <button className="btn-cancel" onClick={onClose}>Cancel</button>
          <button className="btn-create" onClick={save}>
            {state === 'fp' ? 'Mark as false positive' : 'Ignore'}
          </button>
        </div>

      </div>
    </div>
  )
}
