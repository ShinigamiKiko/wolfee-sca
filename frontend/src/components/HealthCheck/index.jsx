import { useState, useEffect } from 'react'

export default function HealthCheck() {
  const [h, setH] = useState(null)

  useEffect(() => {
    fetch('/health').then(r => r.json()).then(setH).catch(e => setH({ error: e.message }))
  }, [])

  if (!h) return null

  if (h.error) return (
    <div style={{marginBottom:12,padding:'8px 14px',borderRadius:8,background:'rgba(208,64,96,.08)',border:'1px solid rgba(208,64,96,.25)',fontSize:11,color:'var(--crit)'}}>
      ⚠ Backend unreachable: {h.error}
    </div>
  )

  const svcs = h.services || {}
  const bad = Object.entries(svcs).filter(([,v]) => !v.ok)

  if (h.status === 'ok') return (
    <div style={{marginBottom:12,padding:'7px 14px',borderRadius:8,background:'rgba(26,138,90,.06)',border:'1px solid rgba(26,138,90,.2)',fontSize:11,color:'var(--safe)'}}>
      ✓ Backend OK — OSV · EPSS · deps.dev reachable
    </div>
  )

  return (
    <div style={{marginBottom:12,padding:'8px 14px',borderRadius:8,background:'rgba(200,112,48,.08)',border:'1px solid rgba(200,112,48,.3)',fontSize:11,color:'var(--high)'}}>
      <b>⚠ Backend degraded</b> — {bad.map(([k,v])=>`${k}: ${v.msg}`).join(' · ')}
      <div style={{marginTop:4,fontSize:10,color:'var(--sub)'}}>
        Firewall must allow outbound TCP 443 → api.osv.dev · api.deps.dev · api.first.org · www.cisa.gov · raw.githubusercontent.com
      </div>
    </div>
  )
}
