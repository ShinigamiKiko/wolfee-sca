import { BG, COL } from './helpers'
import { useState } from 'react'

function SevBadge({ sev }) {
  if (!sev) return <span style={{ color:'var(--dim)', fontSize:11 }}>—</span>
  return <span style={{ fontSize:10, fontWeight:700, padding:'2px 7px', borderRadius:4, background:BG[sev] || BG.UNKNOWN, color:COL[sev] || COL.UNKNOWN }}>{sev}</span>
}

function ReachBadge({ reach }) {
  const map = {
    REACHABLE: { label:'Reachable', bg:'rgba(208,64,96,.1)', color:'#d04060', border:'rgba(208,64,96,.2)' },
    NOT_REACHABLE: { label:'Not reachable', bg:'rgba(26,138,90,.1)', color:'var(--safe)', border:'rgba(26,138,90,.2)' },
    UNKNOWN: { label:'Unknown', bg:'var(--card)', color:'var(--dim)', border:'var(--border)' },
  }
  const cfg = map[reach] || map.UNKNOWN
  return <span style={{ fontSize:9, fontWeight:700, padding:'2px 7px', borderRadius:4, background:cfg.bg, color:cfg.color, border:`1px solid ${cfg.border}`, whiteSpace:'nowrap' }}>{cfg.label}</span>
}

export function NodeRow({ node, depth, open, onToggle, onVulnClick }) {
  const hasKids = (node.children || []).length > 0
  const toxicChild = !node.toxic && node.hasToxicDescendant
  const isRoot = depth === 0
  const fontSize = isRoot ? 18 : 14
  const fontWeight = isRoot ? 800 : 600

  return (
    <div
      style={{display:'grid',gridTemplateColumns:'1fr 90px 120px 90px 60px',gap:8,alignItems:'center',height:68,padding:'10px 16px',borderBottom:'1px solid var(--border)',transition:'background .1s',userSelect:'none',overflow:'hidden'}}
      onMouseEnter={e=>e.currentTarget.style.background='var(--hover)'}
      onMouseLeave={e=>e.currentTarget.style.background=''}
    >
      <div style={{display:'flex',alignItems:'center',minWidth:0,cursor:'default'}}>
        <span style={{display:'inline-block',width:depth*20,flexShrink:0}}/>
        <span
          onClick={e => { e.stopPropagation(); hasKids && onToggle(node.id) }}
          style={{width:24,height:24,display:'inline-flex',alignItems:'center',justifyContent:'center',
            fontSize:9,color:'var(--dim)',borderRadius:4,flexShrink:0,
            transition:'transform .15s',transform:open?'rotate(90deg)':'none',
            opacity:hasKids?1:0,cursor:hasKids?'pointer':'default',
            background:'transparent'}}
        >▶</span>

        <div style={{minWidth:0,display:'flex',flexDirection:'column',gap:2}}>
          <div style={{display:'flex',alignItems:'center',minWidth:0}}>
            {node.hasNestedVuln && (
              <span
                className="deps-vuln-dot"
                title="Nested dependency has CVEs"
                aria-label="Dependency branch has vulnerabilities"
              />
            )}
            <span
              onClick={e => { e.stopPropagation(); onVulnClick && onVulnClick(node) }}
              style={{fontSize,fontWeight,letterSpacing:isRoot?'-.4px':'normal',
                whiteSpace:'nowrap',overflow:'hidden',textOverflow:'ellipsis',cursor:'pointer'}}
            >
              {node.name}
            </span>
            {node.toxic && <span style={{fontSize:9,fontWeight:700,padding:'1px 5px',borderRadius:3,background:'rgba(208,64,96,.12)',color:'#d04060',border:'1px solid rgba(208,64,96,.25)',marginLeft:5,flexShrink:0}}>TOXIC</span>}
            {toxicChild && <span style={{fontSize:9,fontWeight:700,padding:'1px 5px',borderRadius:3,background:'rgba(200,112,48,.1)',color:'#c87030',border:'1px solid rgba(200,112,48,.25)',marginLeft:5,flexShrink:0}}>toxic dep</span>}
            <span style={{fontFamily:'var(--mono)',fontSize:Math.max(fontSize-3,10),color:'var(--sub)',marginLeft:6,flexShrink:0,whiteSpace:'nowrap'}}>{node.ver}</span>
          </div>
          <div style={{fontSize:10,color:'var(--dim)',whiteSpace:'nowrap',overflow:'hidden',textOverflow:'ellipsis'}}>
            Project relation: <b style={{color:'var(--sub)'}}>{node.rel === 'direct' ? 'Direct' : 'Transitive'}</b>
            {' · '}
            Introduced via: <b style={{color:'var(--sub)'}}>{node.introducedVia || ((node.parents && node.parents.length) ? node.parents[0] : '—')}</b>
          </div>
        </div>
      </div>

      <div><span style={{fontSize:9,fontWeight:700,padding:'2px 7px',borderRadius:4,background:node.rel==='direct'?'rgba(26,95,255,.08)':'rgba(255,255,255,.06)',color:node.rel==='direct'?'var(--accent)':'var(--dim)',border:node.rel==='direct'?'1px solid rgba(26,95,255,.18)':'1px solid var(--border)'}}>{node.rel==='direct'?'Direct':'Transitive'}</span></div>

      <div style={{cursor:node.cves>0?'pointer':'default'}} onClick={() => node.cves>0 && onVulnClick && onVulnClick(node)}>{node.cves > 0 ? <span style={{fontFamily:'var(--mono)',fontSize:11,fontWeight:700,color:'var(--crit)',textDecoration:'underline',textUnderlineOffset:2,textDecorationColor:'rgba(224,40,74,.35)'}}>{node.cves} CVE{node.cves > 1 ? 's' : ''}</span> : <span style={{ color:'var(--dim)', fontSize:11 }}>—</span>}</div>
      <div><ReachBadge reach={node.reach} /></div>
      <div>{node.toxic ? <span style={{ fontSize:9, fontWeight:700, padding:'2px 6px', borderRadius:4, background:'rgba(224,40,74,.08)', color:'var(--crit)', border:'1px solid rgba(224,40,74,.2)' }}>Toxic</span> : <span style={{ color:'var(--dim)' }}>—</span>}</div>
    </div>
  )
}

export function VirtualTreeNodes({ rows, onToggle, onVulnClick }) {
  const [scrollTop, setScrollTop] = useState(0)
  const rowHeight = 68
  const viewportHeight = 640
  const overscan = 8
  const start = Math.max(0, Math.floor(scrollTop / rowHeight) - overscan)
  const end = Math.min(rows.length, Math.ceil((scrollTop + viewportHeight) / rowHeight) + overscan)

  return (
    <div className="deps-virtual-viewport" onScroll={e => setScrollTop(e.currentTarget.scrollTop)}>
      <div style={{ height: rows.length * rowHeight, position: 'relative' }}>
        {rows.slice(start, end).map((row, offset) => (
          <div key={row.node.id} style={{ position: 'absolute', top: (start + offset) * rowHeight, left: 0, right: 0 }}>
            <NodeRow node={row.node} depth={row.depth} open={row.open} onToggle={onToggle} onVulnClick={onVulnClick} />
          </div>
        ))}
      </div>
    </div>
  )
}
