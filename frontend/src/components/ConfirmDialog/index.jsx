import { useEffect, useRef } from 'react'

export default function ConfirmDialog({ open, title, message, confirmLabel = 'Confirm', danger = false, busy = false, onConfirm, onCancel }) {
  const ref = useRef(null)

  useEffect(() => {
    const dialog = ref.current
    if (!dialog) return
    if (open && !dialog.open) dialog.showModal()
    if (!open && dialog.open) dialog.close()
  }, [open])

  return (
    <dialog ref={ref} className="confirm-dialog" onCancel={onCancel}>
      <form method="dialog" onSubmit={event => { event.preventDefault(); onConfirm?.() }}>
        <div className="confirm-dialog__head">
          <h3>{title}</h3>
          <button type="button" className="confirm-dialog__close" onClick={onCancel} aria-label="Close">×</button>
        </div>
        <p>{message}</p>
        <div className="confirm-dialog__actions">
          <button type="button" className="btn btn-outline" disabled={busy} onClick={onCancel}>Cancel</button>
          <button type="submit" className={`btn${danger ? ' btn-danger' : ' btn-accent'}`} disabled={busy}>
            {busy ? 'Working…' : confirmLabel}
          </button>
        </div>
      </form>
    </dialog>
  )
}
