import { useRef, useState, useCallback } from 'react'

const MIN_W = 340
const MIN_H = 240
const INIT_W = 540
const EDGE = 6

function clamp(v, lo, hi) { return Math.max(lo, Math.min(hi, v)) }

export default function FloatingPanel({ children, onClose, title }) {
  const initX = typeof window !== 'undefined' ? Math.max(0, window.innerWidth - INIT_W - 24) : 200
  const initH = typeof window !== 'undefined' ? Math.max(MIN_H, window.innerHeight - 140) : 600

  const [pos, setPos] = useState({ x: initX, y: 72 })
  const [size, setSize] = useState({ w: INIT_W, h: initH })

  const posRef = useRef({ x: initX, y: 72 })
  const sizeRef = useRef({ w: INIT_W, h: initH })

  const syncPos = (p) => { posRef.current = p; setPos(p) }
  const syncSize = (s) => { sizeRef.current = s; setSize(s) }

  const onDragDown = useCallback((e) => {
    if (e.button !== 0) return
    e.preventDefault()
    const ox = e.clientX - posRef.current.x
    const oy = e.clientY - posRef.current.y
    const onMove = (me) => {
      syncPos({
        x: clamp(me.clientX - ox, 0, window.innerWidth - sizeRef.current.w),
        y: clamp(me.clientY - oy, 0, window.innerHeight - 60),
      })
    }
    const onUp = () => {
      document.removeEventListener('mousemove', onMove)
      document.removeEventListener('mouseup', onUp)
    }
    document.addEventListener('mousemove', onMove)
    document.addEventListener('mouseup', onUp)
  }, [])

  const onResizeDown = useCallback((e, dir) => {
    if (e.button !== 0) return
    e.preventDefault()
    e.stopPropagation()
    const startX = e.clientX
    const startY = e.clientY
    const startW = sizeRef.current.w
    const startH = sizeRef.current.h
    const startPX = posRef.current.x
    const startPY = posRef.current.y
    const onMove = (me) => {
      const dx = me.clientX - startX
      const dy = me.clientY - startY
      let nw = startW, nh = startH, nx = startPX, ny = startPY
      if (dir.includes('e')) nw = Math.max(MIN_W, startW + dx)
      if (dir.includes('s')) nh = Math.max(MIN_H, startH + dy)
      if (dir.includes('w')) {
        nw = Math.max(MIN_W, startW - dx)
        nx = startPX + (startW - nw)
      }
      if (dir.includes('n')) {
        nh = Math.max(MIN_H, startH - dy)
        ny = startPY + (startH - nh)
      }
      syncSize({ w: nw, h: nh })
      syncPos({ x: nx, y: ny })
    }
    const onUp = () => {
      document.removeEventListener('mousemove', onMove)
      document.removeEventListener('mouseup', onUp)
    }
    document.addEventListener('mousemove', onMove)
    document.addEventListener('mouseup', onUp)
  }, [])

  return (
    <div style={{
      position: 'fixed',
      left: pos.x,
      top: pos.y,
      width: size.w,
      height: size.h,
      zIndex: 1200,
      display: 'flex',
      flexDirection: 'column',
      background: 'var(--bg, #f4f5f7)',
      border: '1px solid var(--border)',
      borderRadius: 12,
      boxShadow: '0 8px 40px rgba(0,0,0,.18), 0 2px 8px rgba(0,0,0,.1)',
      overflow: 'hidden',
      minWidth: MIN_W,
      minHeight: MIN_H,
    }}>
      <div
        onMouseDown={onDragDown}
        style={{
          display: 'flex', alignItems: 'center', justifyContent: 'space-between',
          padding: '0 14px', height: 40, flexShrink: 0,
          background: 'var(--white)', borderBottom: '1px solid var(--border)',
          cursor: 'grab', userSelect: 'none',
        }}
      >
        <span style={{ fontSize: 12, fontWeight: 700, color: 'var(--text)', letterSpacing: '-.2px' }}>{title}</span>
        <button
          onClick={onClose}
          onMouseDown={e => e.stopPropagation()}
          style={{ border: 'none', background: 'none', cursor: 'pointer', fontSize: 16, color: 'var(--dim)', lineHeight: 1, padding: '2px 4px', borderRadius: 4, display: 'flex', alignItems: 'center' }}
        >✕</button>
      </div>

      <div style={{ flex: 1, overflowY: 'auto', overflowX: 'hidden' }}>
        {children}
      </div>

      <div onMouseDown={e => onResizeDown(e, 'e')} style={{ position: 'absolute', right: 0, top: EDGE, bottom: EDGE, width: EDGE, cursor: 'ew-resize' }} />
      <div onMouseDown={e => onResizeDown(e, 'w')} style={{ position: 'absolute', left: 0, top: EDGE, bottom: EDGE, width: EDGE, cursor: 'ew-resize' }} />
      <div onMouseDown={e => onResizeDown(e, 's')} style={{ position: 'absolute', bottom: 0, left: EDGE, right: EDGE, height: EDGE, cursor: 'ns-resize' }} />
      <div onMouseDown={e => onResizeDown(e, 'n')} style={{ position: 'absolute', top: 40, left: EDGE, right: EDGE, height: EDGE, cursor: 'ns-resize' }} />
      <div onMouseDown={e => onResizeDown(e, 'se')} style={{ position: 'absolute', right: 0, bottom: 0, width: 16, height: 16, cursor: 'nwse-resize' }}>
        <svg width="16" height="16" style={{ position: 'absolute', right: 3, bottom: 3, opacity: .35 }}>
          <line x1="14" y1="2" x2="2" y2="14" stroke="currentColor" strokeWidth="1.5" />
          <line x1="14" y1="7" x2="7" y2="14" stroke="currentColor" strokeWidth="1.5" />
          <line x1="14" y1="12" x2="12" y2="14" stroke="currentColor" strokeWidth="1.5" />
        </svg>
      </div>
      <div onMouseDown={e => onResizeDown(e, 'sw')} style={{ position: 'absolute', left: 0, bottom: 0, width: 16, height: 16, cursor: 'nesw-resize' }} />
      <div onMouseDown={e => onResizeDown(e, 'ne')} style={{ position: 'absolute', right: 0, top: 40, width: 16, height: 16, cursor: 'nesw-resize' }} />
      <div onMouseDown={e => onResizeDown(e, 'nw')} style={{ position: 'absolute', left: 0, top: 40, width: 16, height: 16, cursor: 'nwse-resize' }} />
    </div>
  )
}
