import { useState, useEffect, useRef } from 'react'
import { createPortal } from 'react-dom'

export default function DotMenu({ items }) {
  const [open,   setOpen]  = useState(false)
  const [pos,    setPos]   = useState({ top:0, right:0 })
  const btnRef = useRef(null)

  useEffect(() => {
    if (!open) return
    const close = () => setOpen(false)
    document.addEventListener('mousedown', close)
    document.addEventListener('scroll',    close, true)
    return () => {
      document.removeEventListener('mousedown', close)
      document.removeEventListener('scroll',    close, true)
    }
  }, [open])

  const handleOpen = e => {
    e.stopPropagation()
    if (open) { setOpen(false); return }
    const rect = btnRef.current.getBoundingClientRect()
    const dropH = 130
    const top = rect.bottom + window.scrollY + 4
    const right = window.innerWidth - rect.right
    const finalTop = rect.bottom + dropH > window.innerHeight
      ? rect.top + window.scrollY - dropH - 4
      : top
    setPos({ top: finalTop, right })
    setOpen(true)
  }

  const handleItem = (e, fn) => {
    e.stopPropagation()
    setOpen(false)
    fn()
  }

  const drop = open ? createPortal(
    <div
      className="dot-menu__drop dot-menu__drop--show"
      style={{ position:'fixed', top: pos.top - window.scrollY, right: pos.right, zIndex:9999 }}
      onMouseDown={e => e.stopPropagation()}
    >
      {items.map((item, i) => (
        <div key={i}>
          {item.dividerBefore && <div className="dot-menu__sep" />}
          <button
            className={`dot-menu__item${item.danger ? ' dot-menu__item--danger' : ''}`}
            onClick={e => handleItem(e, item.onClick)}
          >
            {item.label}
          </button>
        </div>
      ))}
    </div>,
    document.body
  ) : null

  return (
    <div className="dot-menu">
      <button
        ref={btnRef}
        className={`dot-menu__btn${open ? ' dot-menu__btn--open' : ''}`}
        onClick={handleOpen}
        title="More actions"
      >
        ⋯
      </button>
      {drop}
    </div>
  )
}
