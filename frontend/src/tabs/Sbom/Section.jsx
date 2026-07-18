import { useState } from 'react'
import { COL, SECTION_CFG, cveOf, getLicense, licenseRisk, normSeverity } from './helpers'

const countCves = (vulns = []) => vulns.filter(v => cveOf(v)).length

export default function Section({ kind, items, scanDone, defaultOpen, onSelect }) {
  const [open, setOpen] = useState(defaultOpen)
  const cfg = SECTION_CFG[kind]
  const accent = cfg.accent
  const totalCves = items.reduce((n, x) => n + countCves(x.sd?.vulns || []), 0)
  const cols = '1fr 88px 100px 78px 50px'

  if (!items.length) return null

  return (
    <div style={{ background:'var(--white)', border:'1px solid var(--border)', borderRadius:'var(--r2)', overflow:'hidden', marginBottom:8 }}>
      <div onClick={() => setOpen(o => !o)} style={{ display:'flex', alignItems:'center', gap:11, padding:'13px 18px', cursor:'pointer', userSelect:'none', transition:'background .12s', background:open ? `color-mix(in srgb,${accent} 6%,transparent)` : 'var(--white)', borderLeft:`3px solid ${open ? accent : 'transparent'}` }} onMouseEnter={e => { e.currentTarget.style.background = open ? `color-mix(in srgb,${accent} 6%,transparent)` : 'var(--bg)' }} onMouseLeave={e => { e.currentTarget.style.background = open ? `color-mix(in srgb,${accent} 6%,transparent)` : 'var(--white)' }}>
        <div style={{ width:30, height:30, borderRadius:8, flexShrink:0, display:'flex', alignItems:'center', justifyContent:'center', background:open ? `color-mix(in srgb,${accent} 14%,transparent)` : 'var(--bg)', fontSize:15 }}>{cfg.icon}</div>
        <div style={{ flex:1 }}><div style={{ fontSize:13, fontWeight:800, color:open ? accent : 'var(--ink)' }}>{cfg.label}</div><div style={{ fontSize:10, color:'var(--dim)', marginTop:1 }}>{cfg.desc}</div></div>
        <span style={{ fontFamily:'var(--mono)', fontSize:12, fontWeight:700, padding:'2px 10px', borderRadius:16, background:open ? `color-mix(in srgb,${accent} 12%,transparent)` : 'var(--bg)', color:open ? accent : 'var(--sub)' }}>{items.length}</span>
        {scanDone && totalCves > 0 && <span style={{ fontFamily:'var(--mono)', fontSize:10, fontWeight:700, color:'var(--crit)', background:'rgba(224,40,74,.08)', padding:'2px 8px', borderRadius:6, border:'1px solid rgba(224,40,74,.18)' }}>{totalCves} CVE</span>}
        <span style={{ fontSize:9, color:'var(--dim)', transform:open ? 'rotate(180deg)' : 'none' }}>▼</span>
      </div>

      {open && <div style={{ borderTop:'1px solid var(--border)' }}><div style={{ display:'grid', gridTemplateColumns:cols, gap:8, padding:'6px 18px', background:'var(--bg)', borderBottom:'1px solid var(--border)', fontSize:9, fontWeight:700, color:'var(--dim)', textTransform:'uppercase', letterSpacing:'.09em' }}><span>Package</span><span>Version</span><span>License</span><span>{scanDone ? 'CVEs' : 'Type'}</span><span>{scanDone ? 'Risk' : ''}</span></div>{items.map((item, i) => {
        const { c, sd } = item
        const cveVulns = (sd?.vulns || []).filter(v => cveOf(v))
        const cves = cveVulns.length
        const topSev = sd?.topSev || (cves > 0 ? normSeverity(cveVulns[0]) : '')
        const li = licenseRisk(getLicense(c, sd))
        const purlType = c.purl?.match(/^pkg:([^/]+)/)?.[1]?.toUpperCase() || '—'
        return <div key={i} onClick={() => onSelect(item)} style={{ display:'grid', gridTemplateColumns:cols, gap:8, padding:'10px 18px', borderBottom:i < items.length - 1 ? '1px solid var(--border)' : 'none', cursor:'pointer', alignItems:'center' }} onMouseEnter={e => { e.currentTarget.style.background = 'var(--bg)' }} onMouseLeave={e => { e.currentTarget.style.background = '' }}><div style={{ display:'flex', alignItems:'center', gap:7, minWidth:0 }}>{cves > 0 && <div style={{ width:2, height:16, borderRadius:1, background:COL[topSev] || 'var(--crit)', flexShrink:0 }} />}<span style={{ fontWeight:700, overflow:'hidden', textOverflow:'ellipsis', whiteSpace:'nowrap' }}>{c.name}</span></div><span style={{ fontFamily:'var(--mono)', fontSize:11, color:'var(--dim)' }}>{c.version || '—'}</span><span>{li ? <span style={{ fontSize:9, fontWeight:700, padding:'2px 6px', borderRadius:4, background:li.bg, color:li.color, border:`1px solid ${li.border}` }}>{li.label}</span> : <span style={{ color:'var(--dim)', fontSize:10 }}>—</span>}</span>{scanDone ? <span style={{ fontFamily:'var(--mono)', fontSize:11, fontWeight:700, color:cves > 0 ? COL[topSev] || 'var(--crit)' : 'var(--safe)' }}>{cves > 0 ? `${cves} CVE` : '✓'}</span> : <span style={{ fontSize:9, fontWeight:700, padding:'2px 7px', borderRadius:4, background:`color-mix(in srgb,${accent} 10%,transparent)`, color:accent, border:`1px solid color-mix(in srgb,${accent} 25%,transparent)` }}>{purlType}</span>}{scanDone && <span style={{ fontSize:12, fontWeight:700, color:(sd?.malware?.found || sd?.toxic?.found) ? 'var(--crit)' : 'var(--dim)' }}>{sd?.malware?.found ? 'Malware' : sd?.toxic?.found ? 'Toxic' : '—'}</span>}</div>
      })}</div>}
    </div>
  )
}
