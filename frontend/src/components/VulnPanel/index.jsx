import { useState } from 'react'
import { malwareHref, malwareId, malwareLabel, malwareText } from '../../lib/malware'

const COL = { CRITICAL:'var(--crit)', HIGH:'var(--high)', MEDIUM:'var(--med,#b88a00)', LOW:'var(--accent)', UNKNOWN:'var(--dim)' }
const BG  = { CRITICAL:'rgba(224,40,74,.06)', HIGH:'rgba(212,90,10,.06)', MEDIUM:'rgba(184,138,0,.05)', LOW:'rgba(26,95,255,.05)', UNKNOWN:'rgba(148,170,192,.06)' }

function normSev(v) {
  const s = (v?.severity || v?.sev || '').toUpperCase()
  if (['CRITICAL','HIGH','MEDIUM','LOW'].includes(s)) return s
  const sc = v?.cvss?.cvss3?.score ?? v?.cvss?.cvss4?.score ?? v?.cvss?.cvss2?.score
  if (typeof sc === 'number') {
    if (sc >= 9) return 'CRITICAL'
    if (sc >= 7) return 'HIGH'
    if (sc >= 4) return 'MEDIUM'
    if (sc > 0)  return 'LOW'
  }
  return 'UNKNOWN'
}

function cveId(v) {
  if (v?.cve?.startsWith?.('CVE-')) return v.cve
  if (v?.id?.startsWith?.('CVE-'))  return v.id
  return (v?.aliases||[]).find(x => x?.startsWith?.('CVE-')) || v?.id || ''
}

function ghsaId(v) {
  if (v?.id?.startsWith?.('GHSA-')) return v.id
  return (v?.aliases||[]).find(x => x?.startsWith?.('GHSA-')) || ''
}

function ScoreRing({ score, col }) {
  if (score == null) return null
  return (
    <span style={{
      width:36,height:36,borderRadius:'50%',border:`2.5px solid ${col}`,
      display:'inline-flex',alignItems:'center',justifyContent:'center',
      fontFamily:'var(--mono)',fontSize:11,fontWeight:700,color:col,
      flexShrink:0,marginLeft:'auto',
    }}>{score.toFixed(1)}</span>
  )
}

function VulnCard({ v, isSelected, onClick }) {
  const sev   = normSev(v)
  const id    = cveId(v)
  const ghsa  = ghsaId(v)
  const malId = malwareId(v)
  const score = v?.cvss?.cvss3?.score ?? v?.cvss?.cvss4?.score ?? v?.cvss?.cvss2?.score ?? null
  const col   = COL[sev]
  const bg    = BG[sev]
  const fix   = v.fix || v.fixedIn || ''
  const summary = v.summary || v.sum || v.details || ''

  return (
    <div
      onClick={onClick}
      style={{
        background: isSelected ? bg : 'var(--white)',
        border: `1px solid ${isSelected ? col : 'var(--border)'}`,
        boxShadow: isSelected ? `0 0 0 2px color-mix(in srgb, ${col} 14%, transparent)` : 'none',
        borderRadius: 9,
        padding: '10px 13px',
        marginBottom: 6,
        cursor: 'pointer',
        transition: 'all .12s',
      }}
      onMouseEnter={e => { if (!isSelected) e.currentTarget.style.background = bg }}
      onMouseLeave={e => { if (!isSelected) e.currentTarget.style.background = 'var(--white)' }}
    >
      <div style={{display:'flex',alignItems:'center',gap:7,flexWrap:'wrap'}}>
        {id && <span style={{fontFamily:'var(--mono)',fontSize:12,fontWeight:700,color:'var(--accent)'}}>{id}</span>}
        {ghsa && ghsa !== id && <span style={{fontFamily:'var(--mono)',fontSize:10,color:'var(--dim)'}}>{ghsa}</span>}
        {malId && malId !== id && malId !== ghsa && <span style={{fontFamily:'var(--mono)',fontSize:10,color:'var(--dim)'}}>{malId}</span>}
        <span style={{fontSize:9,fontWeight:700,padding:'2px 6px',borderRadius:4,background:bg,color:col,border:`1px solid color-mix(in srgb, ${col} 20%, transparent)`}}>{sev}</span>
        {v.inKev && <span style={{fontSize:9,fontWeight:700,padding:'2px 6px',borderRadius:4,background:'rgba(224,40,74,.1)',color:'var(--crit)',border:'1px solid rgba(224,40,74,.3)'}}>KEV</span>}
        {v.isMalware && <span style={{fontSize:9,fontWeight:700,padding:'2px 6px',borderRadius:4,background:'rgba(224,40,74,.14)',color:'var(--crit)',border:'1px solid var(--crit)'}}>Malware</span>}
        {v.pocs?.length > 0 && <span style={{fontSize:9,fontWeight:700,padding:'2px 6px',borderRadius:4,background:'rgba(200,112,48,.1)',color:'var(--high)',border:'1px solid rgba(200,112,48,.3)'}}>PoC</span>}
        <ScoreRing score={score} col={col}/>
      </div>
      {summary && <div style={{fontSize:11,color:'var(--sub)',lineHeight:1.5,marginTop:5}}>{summary}</div>}
      {fix && <div style={{fontFamily:'var(--mono)',fontSize:10,color:'var(--safe)',marginTop:4}}>→ Fix: {fix}</div>}
    </div>
  )
}

function VulnDetail({ v, onBack }) {
  const sev   = normSev(v)
  const id    = cveId(v)
  const ghsa  = ghsaId(v)
  const malId = malwareId(v)
  const score3 = v?.cvss?.cvss3?.score
  const score2 = v?.cvss?.cvss2?.score
  const score4 = v?.cvss?.cvss4?.score
  const scope  = v?.cvss?.cvss3?.scope || v?.cvss?.cvss4?.scope || ''
  const col    = COL[sev]
  const bg     = BG[sev]
  const fix    = v.fix || v.fixedIn || ''
  const summary= v.summary || v.sum || ''
  const details= v.details || ''
  const refs   = v.refs || v.references || []
  const malRef = malwareHref(v)

  return (
    <div>
      <button
        onClick={onBack}
        style={{display:'flex',alignItems:'center',gap:5,background:'none',border:'none',
          fontSize:12,fontWeight:600,color:'var(--sub)',cursor:'pointer',padding:'0 0 14px',fontFamily:'var(--sans)'}}
      >← All vulnerabilities</button>

      <div style={{background:bg,border:`1px solid ${col}`,boxShadow:`0 0 0 2px color-mix(in srgb, ${col} 10%, transparent)`,borderRadius:10,padding:'14px 16px',marginBottom:12}}>
        <div style={{display:'flex',alignItems:'center',gap:8,flexWrap:'wrap',marginBottom:6}}>
          {id && <a href={`https://nvd.nist.gov/vuln/detail/${id}`} target="_blank" rel="noreferrer"
            style={{fontFamily:'var(--mono)',fontSize:14,fontWeight:800,color:'var(--accent)',textDecoration:'none'}}>{id}</a>}
          {ghsa && ghsa !== id && <span style={{fontFamily:'var(--mono)',fontSize:11,color:'var(--dim)'}}>{ghsa}</span>}
          {malId && malId !== id && malId !== ghsa && <span style={{fontFamily:'var(--mono)',fontSize:11,color:'var(--dim)'}}>{malId}</span>}
          <span style={{fontSize:10,fontWeight:700,padding:'3px 9px',borderRadius:5,background:bg,color:col,border:`1px solid color-mix(in srgb, ${col} 27%, transparent)`}}>{sev}</span>
          {v.inKev && <span style={{fontSize:10,fontWeight:700,padding:'3px 8px',borderRadius:5,background:'rgba(224,40,74,.1)',color:'var(--crit)',border:'1px solid rgba(224,40,74,.3)'}}>KEV</span>}
          {v.isMalware && <span style={{fontSize:10,fontWeight:700,padding:'3px 8px',borderRadius:5,background:'rgba(224,40,74,.14)',color:'var(--crit)',border:'1px solid var(--crit)'}}>Malware</span>}
          {v.pocs?.length > 0 && <span style={{fontSize:10,fontWeight:700,padding:'3px 8px',borderRadius:5,background:'rgba(200,112,48,.1)',color:'var(--high)',border:'1px solid rgba(200,112,48,.3)'}}>PoC</span>}
          {scope && (
            <span
              title="CVSS Scope — Changed means the impact reaches beyond the originally-affected component (crosses a trust/authority boundary)."
              style={{
                fontSize:10,fontWeight:700,padding:'3px 8px',borderRadius:5,
                fontFamily:'var(--mono)',letterSpacing:'.04em',textTransform:'uppercase',
                color: scope === 'Changed' ? 'var(--crit)' : 'var(--dim)',
                background: scope === 'Changed' ? 'rgba(224,40,74,.08)' : 'var(--card)',
                border: `1px solid ${scope === 'Changed' ? 'rgba(224,40,74,.3)' : 'var(--border)'}`,
              }}
            >Scope: {scope}</span>
          )}
          <div style={{display:'flex',gap:8,marginLeft:'auto'}}>
            {score3 != null && <div style={{textAlign:'center'}}>
              <div style={{fontFamily:'var(--mono)',fontSize:16,fontWeight:800,color:col}}>{score3.toFixed(1)}</div>
              <div style={{fontSize:9,color:'var(--dim)',fontWeight:600}}>CVSSv3</div>
            </div>}
            {score4 != null && <div style={{textAlign:'center'}}>
              <div style={{fontFamily:'var(--mono)',fontSize:14,fontWeight:700,color:'var(--sub)'}}>{score4.toFixed(1)}</div>
              <div style={{fontSize:9,color:'var(--dim)',fontWeight:600}}>CVSSv4</div>
            </div>}
            {score2 != null && <div style={{textAlign:'center'}}>
              <div style={{fontFamily:'var(--mono)',fontSize:14,fontWeight:700,color:'var(--sub)'}}>{score2.toFixed(1)}</div>
              <div style={{fontSize:9,color:'var(--dim)',fontWeight:600}}>CVSSv2</div>
            </div>}
          </div>
        </div>
        {summary && <div style={{fontSize:12,color:'var(--ink)',fontWeight:500,lineHeight:1.5}}>{summary}</div>}
      </div>

      {details && details !== summary && (
        <div style={{marginBottom:12}}>
          <div style={{fontSize:10,fontWeight:700,textTransform:'uppercase',letterSpacing:'.08em',color:'var(--dim)',marginBottom:6}}>Details</div>
          <div style={{fontSize:12,color:'var(--sub)',lineHeight:1.6,background:'var(--card)',borderRadius:8,padding:'10px 12px',border:'1px solid var(--border)'}}>{details}</div>
        </div>
      )}

      {fix && (
        <div style={{marginBottom:12,padding:'10px 14px',background:'rgba(10,158,126,.06)',border:'1px solid rgba(10,158,126,.2)',borderRadius:8}}>
          <div style={{fontSize:10,fontWeight:700,color:'var(--safe)',marginBottom:3}}>FIX AVAILABLE</div>
          <div style={{fontFamily:'var(--mono)',fontSize:12,fontWeight:700,color:'var(--safe)'}}>→ {fix}</div>
        </div>
      )}

      {v.inKev && (
        <div style={{marginBottom:12,padding:'10px 14px',background:'rgba(224,40,74,.05)',border:'1px solid rgba(224,40,74,.2)',borderRadius:8}}>
          <div style={{fontSize:11,fontWeight:700,color:'var(--crit)',marginBottom:2}}>In CISA KEV catalog</div>
          <div style={{fontSize:11,color:'var(--sub)'}}>This vulnerability is actively exploited in the wild.</div>
        </div>
      )}

      {v.isMalware && (
        <div style={{marginBottom:12,padding:'10px 14px',background:'rgba(224,40,74,.07)',border:'1px solid var(--crit)',borderRadius:8}}>
          <div style={{fontSize:11,fontWeight:700,color:'var(--crit)',marginBottom:2}}>Malware advisory</div>
          <div style={{fontSize:11,color:'var(--sub)',lineHeight:1.5}}>{malwareText(v)}</div>
          {malRef && <a href={malRef} target="_blank" rel="noreferrer" style={{fontSize:11,color:'var(--accent)',marginTop:4,display:'inline-block'}}>{malwareLabel(v)} ↗</a>}
        </div>
      )}

      {v.pocs?.length > 0 && (
        <div style={{marginBottom:12}}>
          <div style={{fontSize:10,fontWeight:700,textTransform:'uppercase',letterSpacing:'.08em',color:'var(--dim)',marginBottom:6}}>Public Exploits (PoC) — {v.pocs.length}</div>
          {v.pocs.map((p,i) => (
            <div key={i} style={{padding:'8px 12px',background:'rgba(200,112,48,.05)',border:'1px solid rgba(200,112,48,.15)',borderRadius:7,marginBottom:4,display:'flex',alignItems:'center',gap:10}}>
              <div style={{flex:1,minWidth:0}}>
                <div style={{fontSize:12,fontWeight:600,color:'var(--ink)'}}>{p.name||''}</div>
                <a href={p.url||p} target="_blank" rel="noreferrer"
                  style={{fontFamily:'var(--mono)',fontSize:10,color:'var(--accent)',textDecoration:'none',overflow:'hidden',textOverflow:'ellipsis',whiteSpace:'nowrap',display:'block'}}>
                  {p.url||p}
                </a>
              </div>
              {p.stars > 0 && <span style={{fontSize:10,color:'var(--dim)',flexShrink:0}}>★ {p.stars}</span>}
            </div>
          ))}
        </div>
      )}

      {refs.length > 0 && (
        <div>
          <div style={{fontSize:10,fontWeight:700,textTransform:'uppercase',letterSpacing:'.08em',color:'var(--dim)',marginBottom:6}}>References</div>
          {refs.slice(0,6).map((r,i) => {
            const url = r?.url || r
            return (
              <a key={i} href={url} target="_blank" rel="noreferrer"
                style={{display:'block',fontFamily:'var(--mono)',fontSize:10,color:'var(--accent)',
                  textDecoration:'none',overflow:'hidden',textOverflow:'ellipsis',whiteSpace:'nowrap',
                  marginBottom:3,padding:'2px 0'}}
                onMouseEnter={e=>e.currentTarget.style.textDecoration='underline'}
                onMouseLeave={e=>e.currentTarget.style.textDecoration='none'}
              >{url}</a>
            )
          })}
        </div>
      )}
    </div>
  )
}

export default function VulnPanel({ node, onClose }) {
  const [selected, setSelected] = useState(null)
  if (!node) return null
  const vulns = node.vulns || []

  return (
    <>
      <div onClick={onClose} style={{position:'fixed',inset:0,background:'rgba(13,31,53,.18)',zIndex:998}}/>
      <div style={{
        position:'fixed',right:0,top:0,bottom:0,width:460,
        background:'var(--white)',borderLeft:'1px solid var(--border2)',
        boxShadow:'-8px 0 32px rgba(13,31,53,.12)',
        zIndex:999,display:'flex',flexDirection:'column',
        animation:'fadeIn .18s ease',
      }}>
        <div style={{padding:'14px 18px',borderBottom:'1px solid var(--border)',display:'flex',alignItems:'flex-start',gap:10,flexShrink:0}}>
          <div style={{flex:1,minWidth:0}}>
            <div style={{fontWeight:800,fontSize:15,letterSpacing:'-.3px',overflow:'hidden',textOverflow:'ellipsis',whiteSpace:'nowrap'}}>{node.name}</div>
            <div style={{display:'flex',alignItems:'center',gap:7,marginTop:4,flexWrap:'wrap'}}>
              <span style={{fontFamily:'var(--mono)',fontSize:11,color:'var(--dim)'}}>{node.ver||node.version}</span>
              {node.sys && <span style={{fontSize:10,color:'var(--dim)'}}>· {node.sys}</span>}
              {node.rel && <span style={{fontSize:9,fontWeight:700,padding:'2px 7px',borderRadius:4,
                background:node.rel==='direct'?'rgba(26,95,255,.08)':'var(--card)',
                color:node.rel==='direct'?'var(--accent)':'var(--dim)',
                border:node.rel==='direct'?'1px solid rgba(26,95,255,.18)':'1px solid var(--border)'}}>{node.rel}</span>}
              {node.toxic?.found && <span style={{fontSize:9,fontWeight:700,padding:'2px 7px',borderRadius:4,background:'rgba(224,40,74,.08)',color:'var(--crit)',border:'1px solid rgba(224,40,74,.2)'}}>Toxic</span>}
              {node.malware?.found && <span title={(node.malware.sources||[]).map(s=>s.name).join(', ')} style={{fontSize:9,fontWeight:700,padding:'2px 7px',borderRadius:4,background:'rgba(224,40,74,.14)',color:'var(--crit)',border:'1px solid var(--crit)'}}>Malware{node.malware.discrepancy?` · ${node.malware.discrepancy}`:''}</span>}
              {vulns.length > 0 && <span style={{fontSize:10,color:'var(--sub)',marginLeft:4}}>{vulns.length} CVE{vulns.length!==1?'s':''}</span>}
            </div>
          </div>
          <button onClick={onClose}
            style={{width:28,height:28,border:'1px solid var(--border)',borderRadius:7,background:'var(--card)',
              cursor:'pointer',fontSize:14,color:'var(--sub)',display:'flex',alignItems:'center',justifyContent:'center',
              flexShrink:0,fontFamily:'var(--sans)',transition:'all .12s'}}
            onMouseEnter={e=>{e.currentTarget.style.borderColor='var(--crit)';e.currentTarget.style.color='var(--crit)'}}
            onMouseLeave={e=>{e.currentTarget.style.borderColor='var(--border)';e.currentTarget.style.color='var(--sub)'}}
          >✕</button>
        </div>

        {node.toxic?.found && (
          <div style={{padding:'10px 18px',background:'rgba(224,40,74,.05)',borderBottom:'1px solid rgba(224,40,74,.12)',flexShrink:0}}>
            <div style={{fontSize:11,fontWeight:700,color:'var(--crit)',marginBottom:2}}>{node.toxic.problem_type||'Toxic package'}</div>
            {node.toxic.description && <div style={{fontSize:11,color:'var(--sub)',lineHeight:1.5}}>{node.toxic.description}</div>}
          </div>
        )}

        {node.malware?.found && (
          <div style={{padding:'10px 18px',background:'rgba(224,40,74,.08)',borderBottom:'1px solid var(--crit)',flexShrink:0}}>
            <div style={{fontSize:11,fontWeight:700,color:'var(--crit)',marginBottom:2}}>Malicious package — {node.malware.id||''}</div>
            {node.malware.summary && <div style={{fontSize:11,color:'var(--sub)',lineHeight:1.5}}>{node.malware.summary}</div>}
            {(node.malware.sources||[]).length>0 && <div style={{fontSize:10,color:'var(--dim)',marginTop:4}}>Sources: {(node.malware.sources||[]).map(s => `${s.name}${s.id?` (${s.id})`:''}`).join(' · ')}{node.malware.discrepancy?` — only in ${node.malware.discrepancy.replace('only-','')}`:''}</div>}
            {node.malware.reference && <a href={node.malware.reference} target="_blank" rel="noreferrer" style={{fontSize:11,color:'var(--accent)'}}>{node.malware.reference}</a>}
          </div>
        )}

        <div style={{flex:1,overflowY:'auto',padding:'14px 18px'}}>
          {selected
            ? <VulnDetail v={selected} onBack={() => setSelected(null)}/>
            : vulns.length === 0
              ? <div style={{textAlign:'center',padding:'48px 0',fontSize:12,color:'var(--sub)'}}>
                  {node.cves > 0 ? 'Scan to load detailed CVE data' : 'No vulnerabilities found'}
                </div>
              : vulns.map((v, i) => (
                  <VulnCard
                    key={i}
                    v={v}
                    isSelected={selected === v}
                    onClick={() => setSelected(v)}
                  />
                ))
          }
        </div>
      </div>
    </>
  )
}
