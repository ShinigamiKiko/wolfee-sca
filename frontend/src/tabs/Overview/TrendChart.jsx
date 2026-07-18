import { useEffect, useMemo, useRef, useState } from 'react'

export default function TrendChart({ project, active }) {
  const ref = useRef(null)
  const [hover, setHover] = useState(null)

  const pts = useMemo(() => {
    const scans = (project?.scans || [])
      .filter(sc => sc.s)
      .map(sc => {
        let at = sc.at
        if (!(at instanceof Date)) at = new Date(at || 0)
        return {
          at,
          c: sc.s.C || 0, h: sc.s.H || 0, m: sc.s.M || 0, l: sc.s.L || 0,
          total: (sc.s.C || 0) + (sc.s.H || 0) + (sc.s.M || 0) + (sc.s.L || 0),
        }
      })
      .filter(p => p.at instanceof Date && !Number.isNaN(p.at.getTime()))
      .sort((a, b) => a.at.getTime() - b.at.getTime())
    return scans
  }, [project])

  const pad2 = n => String(n).padStart(2, '0')
  const fmtDate = d => `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())}`
  const fmtTime = d => `${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`
  const fmtDateTime = d => `${fmtDate(d)}  ${fmtTime(d)}`

  useEffect(() => {
    if (!active) return
    const draw = () => {
      const canvas = ref.current
      if (!canvas) return
      const W = Math.max((canvas.parentElement?.clientWidth || 600) - 40, 300)
      const H = 180
      canvas.width = W * devicePixelRatio
      canvas.height = H * devicePixelRatio
      canvas.style.width = W + 'px'
      canvas.style.height = H + 'px'
      const ctx = canvas.getContext('2d')
      ctx.scale(devicePixelRatio, devicePixelRatio)
      ctx.clearRect(0, 0, W, H)

      if (pts.length === 0) {
        ctx.fillStyle = 'rgba(138,160,188,.5)'
        ctx.font = '11px system-ui'
        ctx.textAlign = 'center'
        ctx.fillText('No scan history yet', W / 2, H / 2)
        return
      }

      const pL = 32, pR = 12, pT = 10, pB = 38
      const cW = W - pL - pR, cH = H - pT - pB
      const maxV = Math.max(...pts.map(p => p.total), 1) * 1.15

      ctx.strokeStyle = 'rgba(200,212,232,.5)'
      ctx.lineWidth = 1
      ctx.fillStyle = 'rgba(138,160,188,.9)'
      ctx.font = '9px var(--mono), monospace'
      ctx.textAlign = 'right'
      for (let g = 0; g <= 4; g++) {
        const y = pT + cH * g / 4
        ctx.beginPath()
        ctx.moveTo(pL, y)
        ctx.lineTo(pL + cW, y)
        ctx.stroke()
        const v = Math.round(maxV * (1 - g / 4))
        ctx.fillText(String(v), pL - 4, y + 3)
      }

      const barW = 42
      const slotW = barW + 2
      const baseY = pT + cH
      pts.forEach((p, i) => {
        const x = pL + i * slotW + 4
        const cx = x + barW / 2
        if (p.total > 0) {
          const yTop = baseY - p.total / maxV * cH
          const barH = baseY - yTop
          const fill = hover?.i === i ? '#a0304e' : '#d04060'
          ctx.fillStyle = fill
          ctx.fillRect(x, yTop, barW, barH)
          ctx.fillStyle = 'rgba(255,255,255,.15)'
          ctx.fillRect(x, yTop, barW, 2)
          ctx.fillStyle = hover?.i === i ? '#0d1f35' : 'rgba(13,31,53,.7)'
          ctx.font = (hover?.i === i ? 'bold ' : '') + '10px var(--mono), monospace'
          ctx.textAlign = 'center'
          ctx.fillText(String(p.total), cx, yTop - 4)
        }
      })

      ctx.fillStyle = 'rgba(138,160,188,.9)'
      ctx.font = '9px var(--mono), monospace'
      ctx.textAlign = 'center'
      pts.forEach((p, i) => {
        const cx = pL + i * slotW + 4 + barW / 2
        if (cx > pL + cW - 10) return
        const d = p.at
        ctx.fillText(`${pad2(d.getMonth() + 1)}-${pad2(d.getDate())}`, cx, H - 22)
        ctx.fillText(fmtTime(d), cx, H - 10)
      })
    }
    const t = setTimeout(draw, 60)
    return () => clearTimeout(t)
  }, [pts, active, hover])

  const handleMouseMove = (e) => {
    const canvas = ref.current
    if (!canvas || pts.length === 0) return
    const rect = canvas.getBoundingClientRect()
    const x = e.clientX - rect.left
    const pL = 32
    const barW = 42
    const slotW = barW + 2
    const rel = x - pL
    const idx = Math.max(0, Math.min(pts.length - 1, Math.floor(rel / slotW)))
    setHover({ i: idx, x: e.clientX - rect.left, y: e.clientY - rect.top })
  }

  const tooltip = hover && pts[hover.i] ? pts[hover.i] : null

  return (
    <div style={{ position: 'relative' }}>
      <canvas ref={ref} style={{ width: '100%', display: 'block', cursor: pts.length ? 'pointer' : 'default' }} onMouseMove={handleMouseMove} onMouseLeave={() => setHover(null)} />
      {tooltip && (
        <div style={{ position: 'absolute', left: Math.min(hover.x + 12, 240), top: 8, background: 'var(--white, #fff)', border: '1px solid var(--border, #dce7f2)', borderRadius: 8, padding: '8px 10px', fontSize: 11, boxShadow: '0 4px 12px rgba(13,31,53,.08)', pointerEvents: 'none', minWidth: 180, zIndex: 2 }}>
          <div style={{ fontFamily: 'var(--mono), monospace', fontWeight: 700, color: 'var(--text, #0d1f35)', marginBottom: 4 }}>{tooltip.at instanceof Date && !Number.isNaN(tooltip.at.getTime()) ? fmtDateTime(tooltip.at) : '—'}</div>
          <div style={{ display: 'flex', justifyContent: 'space-between', gap: 8, color: '#d04060', fontWeight: 700, borderBottom: '1px solid var(--border)', paddingBottom: 3, marginBottom: 3 }}><span>Total</span><span>{tooltip.total}</span></div>
          {tooltip.c > 0 && <div style={{ display: 'flex', justifyContent: 'space-between', gap: 8, color: '#d04060' }}><span>Critical</span><span>{tooltip.c}</span></div>}
          {tooltip.h > 0 && <div style={{ display: 'flex', justifyContent: 'space-between', gap: 8, color: '#c87030' }}><span>High</span><span>{tooltip.h}</span></div>}
          {tooltip.m > 0 && <div style={{ display: 'flex', justifyContent: 'space-between', gap: 8, color: '#a88020' }}><span>Medium</span><span>{tooltip.m}</span></div>}
          {tooltip.l > 0 && <div style={{ display: 'flex', justifyContent: 'space-between', gap: 8, color: '#2a6aaa' }}><span>Low</span><span>{tooltip.l}</span></div>}
        </div>
      )}
    </div>
  )
}
