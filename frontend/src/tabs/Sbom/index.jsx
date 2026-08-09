import { useRef, useState } from 'react'
import VulnPanel from '../../components/VulnPanel'
import ScanRow from './ScanRow'
import { BG, COL, buildChain, cveOf, getLicense, licenseRisk, normSeverity } from './helpers'
import ActionButton from '../../components/ActionButton'
import ConfirmDialog from '../../components/ConfirmDialog'

const detailBackBtnStyle = { marginBottom:18, lineHeight:1 }
const detailBackArrowStyle = { display:'inline-flex', alignItems:'center', justifyContent:'center', transform:'translateY(-1px)' }
const countCves = (vulns = []) => vulns.filter(v => cveOf(v)).length

function PkgDetail({ c, sd, onBack, project }) {
  const vulns  = sd?.vulns || []
  const cveVulns = vulns.filter(v => cveOf(v))
  const rel    = sd?.rel || c._sbomRel
  const lic    = getLicense(c, sd)
  const licInfo = licenseRisk(lic)
  const showMalwareDescriptionRow = sd?.malware?.found && cveVulns.length === 0
  return (
    <div>
      <button className="back-btn" onClick={onBack} style={detailBackBtnStyle}>
        <span style={detailBackArrowStyle}>←</span>
        <span>All packages</span>
      </button>
      <div style={{background:'var(--white)',border:'1px solid var(--border)',borderRadius:'var(--r2)',overflow:'hidden'}}>
        <div style={{padding:'16px 20px',borderBottom:'1px solid var(--border)',display:'flex',alignItems:'center',gap:10,flexWrap:'wrap'}}>
          <div style={{flex:1}}>
            <div style={{fontWeight:800,fontSize:16}}>{c.name}</div>
            <div style={{fontFamily:'var(--mono)',fontSize:12,color:'var(--dim)',marginTop:2}}>{c.version}</div>
          </div>
          {rel && <span style={{fontSize:11,fontWeight:700,padding:'3px 10px',borderRadius:6,background:rel==='direct'?'rgba(26,95,255,.08)':'var(--bg)',color:rel==='direct'?'var(--accent)':'var(--dim)',border:'1px solid var(--border)'}}>{rel}</span>}
          {licInfo && <span style={{fontSize:10,fontWeight:700,padding:'2px 9px',borderRadius:5,background:licInfo.bg,color:licInfo.color,border:`1px solid ${licInfo.border}`}}>{licInfo.label}</span>}
          {sd?.toxic?.found && <span style={{fontSize:11,fontWeight:700,padding:'3px 10px',borderRadius:6,background:'rgba(224,40,74,.08)',color:'var(--crit)',border:'1px solid rgba(224,40,74,.2)'}}>Toxic</span>}
          {sd?.malware?.found && <span title={(sd.malware.sources||[]).map(s=>s.name).join(', ')} style={{fontSize:11,fontWeight:700,padding:'3px 10px',borderRadius:6,background:'rgba(224,40,74,.14)',color:'var(--crit)',border:'1px solid var(--crit)'}}>Malware{sd.malware.discrepancy?` · ${sd.malware.discrepancy}`:''}</span>}
        </div>
        {c.purl && <div style={{padding:'8px 20px',borderBottom:'1px solid var(--border)',fontSize:11,fontFamily:'var(--mono)',color:'var(--dim)'}}>{c.purl}</div>}

        {(sd?.rel || c._sbomRel) === 'transitive' && (() => {
          const { chain, root, rootVer } = buildChain(c.name, c['bom-ref'] || c._sbomRef, project)
          if (chain.length <= 1) return null
          return (
            <div style={{borderBottom:'1px solid rgba(10,158,126,.2)',background:'rgba(10,158,126,.03)',padding:'12px 20px'}}>
              <div style={{fontSize:10,fontWeight:700,textTransform:'uppercase',letterSpacing:'.08em',color:'var(--dim)',marginBottom:10}}>Introduced by</div>
              <div style={{display:'flex',alignItems:'center',flexWrap:'wrap',gap:6,marginBottom:12}}>
                {chain.map((name, i) => {
                  const isRoot = i===0; const isTarget = i===chain.length-1
                  return (
                    <span key={i} style={{display:'flex',alignItems:'center',gap:6}}>
                      <span style={{
                        fontFamily:'var(--mono)',fontSize:12,fontWeight:isRoot||isTarget?700:400,
                        padding:'3px 10px',borderRadius:6,
                        background:isRoot?'rgba(10,158,126,.1)':isTarget?'rgba(208,64,96,.08)':'var(--card)',
                        color:isRoot?'var(--safe)':isTarget?'var(--crit)':'var(--sub)',
                        border:`1px solid ${isRoot?'rgba(10,158,126,.3)':isTarget?'rgba(208,64,96,.25)':'var(--border)'}`,
                      }}>{name}</span>
                      {i < chain.length-1 && <span style={{color:'var(--dim)',fontSize:13}}>→</span>}
                    </span>
                  )
                })}
              </div>
              {root && root !== c.name && (sd?.vulns?.length > 0) && (
                <div style={{display:'flex',alignItems:'flex-start',gap:10,padding:'10px 14px',borderRadius:8,background:'rgba(10,158,126,.08)',border:'1px solid rgba(10,158,126,.28)'}}>
                  <span style={{fontSize:15,flexShrink:0,color:'var(--safe)'}}>↑</span>
                  <div style={{fontSize:12,color:'var(--ink)',lineHeight:1.6}}>
                    Update{' '}<span style={{fontFamily:'var(--mono)',fontWeight:700,color:'var(--safe)'}}>{root}</span>
                    {rootVer && <span style={{fontFamily:'var(--mono)',color:'var(--dim)',fontSize:11}}> ({rootVer})</span>}
                    {' '}to its latest stable version — this will update{' '}
                    <span style={{fontFamily:'var(--mono)',fontWeight:700,color:'var(--crit)'}}>{c.name}</span> transitively and remove this vulnerability.
                  </div>
                </div>
              )}
            </div>
          )
        })()}
        {sd?.toxic?.found && (
          <div style={{padding:'12px 20px',borderBottom:'1px solid var(--border)',background:'rgba(224,40,74,.03)',borderLeft:'3px solid var(--crit)'}}>
            <div style={{fontSize:11,fontWeight:700,color:'var(--crit)',marginBottom:4}}>{sd.toxic.problemType}</div>
            <div style={{fontSize:12,color:'var(--sub)',lineHeight:1.6}}>{sd.toxic.description}</div>
          </div>
        )}
        {sd?.malware?.found && (
          <div style={{padding:'12px 20px',borderBottom:'1px solid var(--border)',background:'rgba(224,40,74,.06)',borderLeft:'3px solid var(--crit)'}}>
            <div style={{fontSize:11,fontWeight:700,color:'var(--crit)',marginBottom:4}}>Malicious package — {sd.malware.id || 'unknown ID'}</div>
            {sd.malware.summary && <div style={{fontSize:12,color:'var(--sub)',lineHeight:1.6}}>{sd.malware.summary}</div>}
            {(sd.malware.sources||[]).length>0 && <div style={{fontSize:10,color:'var(--dim)',marginTop:6}}>Sources: {(sd.malware.sources||[]).map(s => `${s.name}${s.id?` (${s.id})`:''}`).join(' · ')}{sd.malware.discrepancy?` — only in ${sd.malware.discrepancy.replace('only-','')}`:''}</div>}
            {sd.malware.reference && <div style={{fontSize:11,marginTop:4}}><a href={sd.malware.reference} target="_blank" rel="noreferrer" style={{color:'var(--accent)'}}>{sd.malware.reference}</a></div>}
          </div>
        )}
        <div style={{padding:'10px 20px',background:'var(--bg)',borderBottom:'1px solid var(--border)',fontSize:10,fontWeight:700,color:'var(--dim)',textTransform:'uppercase',letterSpacing:'.08em'}}>
          {cveVulns.length} Vulnerabilit{cveVulns.length===1?'y':'ies'}
        </div>
        {cveVulns.length === 0 && !showMalwareDescriptionRow
          ? <div style={{padding:'28px',textAlign:'center',fontSize:12,color:'var(--safe)'}}>✓ No vulnerabilities</div>
          : <>
              {showMalwareDescriptionRow && (
                <div style={{display:'flex',alignItems:'center',gap:10,padding:'11px 20px',borderBottom:cveVulns.length>0?'1px solid var(--border)':'none'}}>
                  <div style={{width:3,height:26,borderRadius:2,background:'var(--crit)',flexShrink:0}}/>
                  <div style={{flex:1}}>
                    <div style={{display:'flex',alignItems:'center',gap:8,flexWrap:'wrap'}}>
                      <span style={{fontSize:10,fontWeight:700,padding:'2px 6px',borderRadius:4,background:'rgba(224,40,74,.14)',color:'var(--crit)',border:'1px solid var(--crit)'}}>Malware</span>
                      <span style={{fontSize:10,fontWeight:700,padding:'2px 7px',borderRadius:4,background:'var(--card)',color:'var(--sub)',border:'1px solid var(--border)'}}>Description</span>
                      {sd?.malware?.reference && <a href={sd.malware.reference} target="_blank" rel="noreferrer" style={{fontFamily:'var(--mono)',fontSize:10,fontWeight:700,color:'var(--accent)'}}>Advisory ↗</a>}
                    </div>
                    <div style={{fontSize:11,color:'var(--sub)',marginTop:2}}>{sd?.malware?.summary || 'This package is flagged as malware.'}</div>
                  </div>
                </div>
              )}
              {cveVulns.map((v,i) => {
              const sc = normSeverity(v); const cve = cveOf(v)
              return (
                <div key={i} style={{display:'flex',alignItems:'center',gap:10,padding:'11px 20px',borderBottom:i<cveVulns.length-1?'1px solid var(--border)':'none'}}>
                  <div style={{width:3,height:26,borderRadius:2,background:COL[sc]||'var(--dim)',flexShrink:0}}/>
                  <div style={{flex:1}}>
                    <div style={{display:'flex',alignItems:'center',gap:8,flexWrap:'wrap'}}>
                      {cve && <a href={`https://nvd.nist.gov/vuln/detail/${cve}`} target="_blank" rel="noreferrer" style={{fontFamily:'var(--mono)',fontSize:12,fontWeight:700,color:'var(--accent)'}}>{cve}</a>}
                      <span style={{fontSize:10,fontWeight:700,padding:'2px 7px',borderRadius:4,background:BG[sc]||BG.UNKNOWN,color:COL[sc]||COL.UNKNOWN}}>{sc}</span>
                      {v.inKev && <span style={{fontSize:10,fontWeight:700,padding:'2px 6px',borderRadius:4,background:'rgba(224,40,74,.1)',color:'var(--crit)',border:'1px solid rgba(224,40,74,.2)'}}>KEV</span>}
                      {v.isMalware && <span title={v.malwareRef||''} style={{fontSize:10,fontWeight:700,padding:'2px 6px',borderRadius:4,background:'rgba(224,40,74,.14)',color:'var(--crit)',border:'1px solid var(--crit)'}}>Malware</span>}
                      {v.pocs?.length>0 && <span style={{fontSize:10,fontWeight:700,padding:'2px 6px',borderRadius:4,background:'rgba(212,90,10,.1)',color:'var(--high)',border:'1px solid rgba(212,90,10,.2)'}}>PoC</span>}
                      {v.fix && <span style={{fontFamily:'var(--mono)',fontSize:10,padding:'2px 7px',borderRadius:4,background:'rgba(10,158,126,.08)',color:'var(--safe)',border:'1px solid rgba(10,158,126,.2)'}}>→ {v.fix}</span>}
                    </div>
                    <div style={{fontSize:11,color:'var(--sub)',marginTop:2}}>{v.summary}</div>
                  </div>
                </div>
              )
            })}
            </>
        }
      </div>
    </div>
  )
}

const SECTION_CFG = {
  direct:     { accent:'var(--accent)', label:'Direct',     icon:'◈', desc:'Your project imports directly' },
  transitive: { accent:'var(--teal,#0891b2)', label:'Transitive', icon:'◎', desc:'Dependencies of dependencies' },
  unknown:    { accent:'var(--dim)',    label:'Unknown',    icon:'◇', desc:'Relation not resolved' },
}

function Section({ kind, items, scanDone, defaultOpen, onSelect, onRemove }) {
  const [open, setOpen] = useState(defaultOpen)
  const cfg = SECTION_CFG[kind]
  const accent = cfg.accent
  const totalCves = items.reduce((n,x) => n + countCves(x.sd?.vulns || []), 0)
  const cols = '1fr 88px 100px 78px 50px'

  if (!items.length) return null
  return (
    <div style={{background:'var(--white)',border:'1px solid var(--border)',borderRadius:'var(--r2)',overflow:'hidden',marginBottom:8}}>
      <div onClick={() => setOpen(o=>!o)} onKeyDown={event => { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); setOpen(o => !o) } }} role="button" tabIndex={0} style={{display:'flex',alignItems:'center',gap:11,padding:'13px 18px',cursor:'pointer',userSelect:'none',transition:'background .12s',background:open?`color-mix(in srgb,${accent} 6%,transparent)`:'var(--white)',borderLeft:`3px solid ${open?accent:'transparent'}`}}
        onMouseEnter={e=>e.currentTarget.style.background=open?`color-mix(in srgb,${accent} 6%,transparent)`:'var(--bg)'}
        onMouseLeave={e=>e.currentTarget.style.background=open?`color-mix(in srgb,${accent} 6%,transparent)`:'var(--white)'}
      >
        <div style={{width:30,height:30,borderRadius:8,flexShrink:0,display:'flex',alignItems:'center',justifyContent:'center',background:open?`color-mix(in srgb,${accent} 14%,transparent)`:'var(--bg)',fontSize:15,transition:'background .2s'}}>{cfg.icon}</div>
        <div style={{flex:1}}>
          <div style={{fontSize:14,fontWeight:800,color:open?accent:'var(--ink)',transition:'color .15s'}}>{cfg.label}</div>
          <div style={{fontSize:10,color:'var(--dim)',marginTop:1}}>{cfg.desc}</div>
        </div>
        <span style={{fontFamily:'var(--mono)',fontSize:12,fontWeight:700,padding:'2px 10px',borderRadius:16,background:open?`color-mix(in srgb,${accent} 12%,transparent)`:'var(--bg)',color:open?accent:'var(--sub)',transition:'all .2s'}}>{items.length}</span>
        {scanDone && totalCves > 0 && <span style={{fontFamily:'var(--mono)',fontSize:10,fontWeight:700,color:'var(--crit)',background:'rgba(224,40,74,.08)',padding:'2px 8px',borderRadius:6,border:'1px solid rgba(224,40,74,.18)'}}>{totalCves} CVE</span>}
        <span style={{fontSize:9,color:'var(--dim)',transition:'transform .22s cubic-bezier(.4,0,.2,1)',transform:open?'rotate(180deg)':'none'}}>▼</span>
      </div>
      {open && (
        <div style={{borderTop:'1px solid var(--border)'}}>
          <div style={{display:'grid',gridTemplateColumns:`${cols} 28px`,gap:8,padding:'6px 18px',background:'var(--bg)',borderBottom:'1px solid var(--border)',fontSize:9,fontWeight:700,color:'var(--dim)',textTransform:'uppercase',letterSpacing:'.09em'}}>
            <span>Package</span><span>Version</span><span>License</span><span>{scanDone?'CVEs':'Type'}</span><span>{scanDone?'Toxic':''}</span><span />
          </div>
          {items.map((item,i) => {
            const {c,sd} = item
            const cves = countCves(sd?.vulns || [])
            const topSev = sd?.topSev||(cves>0?normSeverity((sd?.vulns || []).find(v => cveOf(v))):'')
            const lic = getLicense(c,sd)
            const li = licenseRisk(lic)
            const purlType = c.purl?.match(/^pkg:([^/]+)/)?.[1]?.toUpperCase()||'—'
            return (
              <div key={i} onClick={()=>onSelect(item)} onKeyDown={event => { if ((event.key === 'Enter' || event.key === ' ') && event.target === event.currentTarget) { event.preventDefault(); onSelect(item) } }} role="button" tabIndex={0} style={{display:'grid',gridTemplateColumns:`${cols} 28px`,gap:8,padding:'10px 18px',borderBottom:i<items.length-1?'1px solid var(--border)':'none',cursor:'pointer',alignItems:'center',transition:'background .1s'}}
                onMouseEnter={e=>e.currentTarget.style.background='var(--bg)'}
                onMouseLeave={e=>e.currentTarget.style.background=''}
              >
                <div style={{display:'flex',alignItems:'center',gap:7,minWidth:0}}>
                  {cves>0&&<div style={{width:2,height:16,borderRadius:1,background:COL[topSev]||'var(--crit)',flexShrink:0}}/>}
                  <span style={{fontWeight:700,fontSize:14,overflow:'hidden',textOverflow:'ellipsis',whiteSpace:'nowrap'}}>{c.name}</span>
                </div>
                <span style={{fontFamily:'var(--mono)',fontSize:11,color:'var(--dim)'}}>{c.version||'—'}</span>
                <span>{li?<span style={{fontSize:9,fontWeight:700,padding:'2px 6px',borderRadius:4,background:li.bg,color:li.color,border:`1px solid ${li.border}`}}>{li.label}</span>:<span style={{color:'var(--dim)',fontSize:10}}>—</span>}</span>
                {scanDone
                  ? <span style={{fontFamily:'var(--mono)',fontSize:11,fontWeight:700,color:cves>0?COL[topSev]||'var(--crit)':'var(--safe)'}}>{cves>0?`${cves} CVE`:'✓'}</span>
                  : <span style={{fontSize:10,fontWeight:600,color:'var(--sub)'}}>{purlType}</span>
                }
                 {scanDone && <span style={{fontSize:12,fontWeight:700,color:sd?.toxic?.found?'var(--crit)':'var(--dim)'}}>{sd?.toxic?.found?'Toxic':'—'}</span>}
                 <button type="button" title="Remove component from view" aria-label={`Remove ${c.name}`} onClick={e => {
                   e.stopPropagation()
                   if (confirm(`Remove component "${c.name}@${c.version || ''}" from this view?`)) onRemove?.(c)
                 }} style={{width:24,height:24,border:'1px solid rgba(224,40,74,.25)',borderRadius:6,background:'transparent',color:'var(--crit)',cursor:'pointer'}}>×</button>
              </div>
            )
          })}
        </div>
      )}
    </div>
  )
}

function SbomView({ project: p, onBack }) {
  const [selected, setSelected] = useState(null)
  const [query, setQuery] = useState('')
  const [removed, setRemoved] = useState(() => new Set())

  const scanDone = p.st === 'scanned' && p.scanResults?.length > 0

  const scanResults = p.scanResults || []
  const byPkg = new Map()
  const byPurl = new Map()
  for (const d of scanResults) {
    if (d.pkg && !byPkg.has(d.pkg)) byPkg.set(d.pkg, d)
    if (d.purl && !byPurl.has(d.purl)) byPurl.set(d.purl, d)
  }
  const findScan = (c) => {
    if (!scanResults.length) return null
    return byPkg.get(c.name) ||
      (c.purl ? byPurl.get(c.purl) : null) ||
      scanResults.find(d => c.name?.endsWith('/'+d.pkg) || c.name?.endsWith(':'+d.pkg)) ||
      null
  }

  const componentKey = c => c['bom-ref'] || c._sbomRef || c.purl || `${c.name}@${c.version || ''}`
  const normalizedQuery = query.trim().toLowerCase()
  const enriched = (p.components||[]).filter(c => {
    if (removed.has(componentKey(c))) return false
    if (!normalizedQuery) return true
    return [c.name, c.version, c.purl].some(value => String(value || '').toLowerCase().includes(normalizedQuery))
  }).map(c => {
    const sd = findScan(c)
    return { c, sd, rel: sd?.rel || c._sbomRel || 'unknown' }
  })

  const direct     = enriched.filter(x => x.rel === 'direct')
  const transitive = enriched.filter(x => x.rel === 'transitive')
  const unknown    = enriched.filter(x => x.rel !== 'direct' && x.rel !== 'transitive')

  if (selected) return <PkgDetail c={selected.c} sd={selected.sd} onBack={() => setSelected(null)} project={p}/>

  const scan = p._activeScan
  const prev = p._prevScan
  const SEV  = {C:'#e0284a',H:'#d45a0a',M:'#b88a00',L:'#1a5fff'}
  const pkgDiff = prev?.pkgs != null ? enriched.length - prev.pkgs : null
  const cveDiff = prev?.t != null ? scan?.t - prev.t : null

  return (
    <div>
      <button className="back-btn" onClick={onBack}>← All scans</button>

      {scanDone && scan && (
        <div style={{display:'flex',gap:8,marginBottom:16,flexWrap:'wrap',alignItems:'center'}}>
          <div style={{padding:'8px 14px',borderRadius:'var(--r)',background:'var(--white)',border:'1px solid var(--border)',display:'flex',alignItems:'center',gap:10}}>
            <span style={{fontSize:22,fontWeight:900,fontFamily:'var(--mono)',color:'var(--accent)',letterSpacing:'-1px'}}>{enriched.length}</span>
            <div>
              <div style={{fontSize:10,fontWeight:700,color:'var(--dim)',textTransform:'uppercase',letterSpacing:'.07em'}}>Packages</div>
              {pkgDiff > 0 && <div style={{fontSize:10,fontFamily:'var(--mono)',fontWeight:700,color:'var(--crit)'}}>+{pkgDiff}</div>}
            </div>
          </div>
          {scan.t > 0 && (
            <div style={{padding:'8px 14px',borderRadius:'var(--r)',background:'rgba(224,40,74,.06)',border:'1px solid rgba(224,40,74,.15)',display:'flex',alignItems:'center',gap:10}}>
              <span style={{fontSize:22,fontWeight:900,fontFamily:'var(--mono)',color:'var(--crit)',letterSpacing:'-1px'}}>{scan.t}</span>
              <div>
                <div style={{fontSize:10,fontWeight:700,color:'var(--dim)',textTransform:'uppercase',letterSpacing:'.07em'}}>CVEs</div>
                {cveDiff > 0 && <div style={{fontSize:10,fontFamily:'var(--mono)',fontWeight:700,color:'var(--crit)'}}>+{cveDiff}</div>}
              </div>
            </div>
          )}
          {['C','H','M','L'].map(k => {
            if (!scan.s?.[k]) return null
            return (
              <div key={k} style={{padding:'8px 14px',borderRadius:'var(--r)',background:`${SEV[k]}09`,border:`1px solid ${SEV[k]}22`,display:'flex',alignItems:'center',gap:8}}>
                <span style={{fontSize:20,fontWeight:900,fontFamily:'var(--mono)',color:SEV[k],letterSpacing:'-1px'}}>{scan.s[k]}</span>
                <div style={{fontSize:10,fontWeight:700,color:SEV[k],textTransform:'uppercase',letterSpacing:'.07em'}}>{{C:'Critical',H:'High',M:'Medium',L:'Low'}[k]}</div>
              </div>
            )
          })}
        </div>
      )}

      {!scanDone && (
        <div style={{padding:'10px 16px',marginBottom:16,background:'rgba(26,95,255,.05)',border:'1px solid rgba(26,95,255,.12)',borderRadius:'var(--r)',fontSize:11,color:'var(--sub)'}}>
          SBOM imported — <b style={{color:'var(--accent)'}}>{enriched.length}</b> packages. Automatic scan is running or pending.
        </div>
      )}

      <div style={{display:'flex',gap:8,alignItems:'center',marginBottom:12}}>
        <input value={query} onChange={e => setQuery(e.target.value)} placeholder="Search components..." aria-label="Search components"
          style={{flex:1,height:34,padding:'0 12px',border:'1px solid var(--border)',borderRadius:8,fontSize:12,background:'var(--white)',color:'var(--text)'}} />
        {query && <button className="btn btn-outline" onClick={() => setQuery('')}>Clear</button>}
      </div>
      <Section kind="direct" items={direct} scanDone={scanDone} defaultOpen={true} onSelect={setSelected}
        onRemove={c => setRemoved(prev => new Set([...prev, componentKey(c)]))}/>
      <Section kind="transitive" items={transitive} scanDone={scanDone} defaultOpen={false} onSelect={setSelected}
        onRemove={c => setRemoved(prev => new Set([...prev, componentKey(c)]))}/>
      <Section kind="unknown" items={unknown} scanDone={scanDone} defaultOpen={false} onSelect={setSelected}
        onRemove={c => setRemoved(prev => new Set([...prev, componentKey(c)]))}/>
    </div>
  )
}

export default function SbomTab({ project: p, auth, onDeleteScan, onImport }) {
  const [openScanIdx, setOpenScanIdx] = useState(null)
  const [deleteScanIdx, setDeleteScanIdx] = useState(null)
  const fileRef = useRef(null)

  const scans = p.scans || []

  const handleFile = (e) => {
    const files = Array.from(e.target.files || [])
    e.target.value = ''
    if (!files.length) return
    onImport?.(files)
  }

  const ImportButton = (
    <>
       <input ref={fileRef} type="file" accept=".json,.sbom,application/json" multiple style={{display:'none'}} onChange={handleFile}/>
       <ActionButton className="btn btn-accent" permission="BOM_UPLOAD" can={auth?.can} onClick={() => fileRef.current?.click()}>↑ Import SBOM</ActionButton>
    </>
  )

  if (!p.components?.length && !scans.length) return (
    <div>
       <div style={{display:'flex',gap:8,alignItems:'center',justifyContent:'space-between',marginBottom:14,flexWrap:'wrap'}}>
         <div>{ImportButton}</div>
       </div>
      <div style={{padding:'60px',textAlign:'center',fontSize:12,color:'var(--dim)',background:'var(--white)',border:'1px solid var(--border)',borderRadius:'var(--r2)'}}>
        No SBOM yet — click <b>↑ Import SBOM</b> to upload a CycloneDX or SPDX JSON
      </div>
    </div>
  )

  if (openScanIdx !== null) {
    const scan = scans[openScanIdx]
    const prev = openScanIdx > 0 ? scans[openScanIdx - 1] : null
    const pView = {
      ...p,
      components: scan.components || [],
      scanComponents: scan.scanComponents || [],
      sbomDeps: scan.sbomDeps || {},
      sbomRoots: scan.sbomRoots || [],
      pkgs: scan.pkgs ?? p.pkgs,
      fmt: scan.fmt ?? p.fmt,
      scanResults: scan.scanResults || null,
      s:   scan.s,
      t:   scan.t,
      poc: scan.poc,
      tox: scan.tox,
      st:  scan.scanResults ? 'scanned' : 'idle',
      _activeScan: scan,
      _prevScan:   prev,
    }
    return <SbomView project={pView} onBack={() => setOpenScanIdx(null)}/>
  }

  const SEV = {C:'#e0284a',H:'#d45a0a',M:'#b88a00',L:'#1a5fff'}

  return (
    <div>
      {scans.length > 0 && (() => {
        const latest      = scans[scans.length - 1]
        const latestComps = latest.components || []
        const latestDirect     = latestComps.filter(c => c._sbomRel === 'direct').length
        const latestTransitive = latestComps.filter(c => c._sbomRel === 'transitive').length
        const latestVulns      = (latest.t || 0) +
          (latest.scanResults || []).filter(r => r.toxic?.found).length +
          (latest.scanResults || []).filter(r => r.malware?.found).length

        const cards = [
          { label: 'Components',    value: latestComps.length, color: 'var(--accent)', sub: 'total in latest SBOM'  },
          { label: 'Direct',        value: latestDirect,       color: 'var(--accent)', sub: 'directly imported'     },
          { label: 'Transitive',    value: latestTransitive,   color: 'var(--teal)',   sub: 'deps of dependencies'  },
          { label: 'Vulnerabilities', value: latestVulns,      color: 'var(--crit)',   sub: 'CVE · toxic · malware' },
        ]
        return (
          <div style={{display:'grid',gridTemplateColumns:'repeat(4,1fr)',gap:8,marginBottom:10}}>
            {cards.map(c => (
              <div key={c.label} className="stat-card" style={{padding:'8px 10px'}}>
                <div className="stat-card__top" style={{background:c.color}}/>
                <div className="stat-card__glow" style={{background:c.color,width:40,height:40,top:-10,right:-10}}/>
                <div className="stat-card__label" style={{fontSize:9,marginBottom:4}}>{c.label}</div>
                <div className="stat-card__num" style={{color:c.color,fontSize:20,letterSpacing:'-1px',marginBottom:2}}>{c.value}</div>
                <div className="stat-card__sub" style={{fontSize:9}}>{c.sub}</div>
              </div>
            ))}
          </div>
        )
      })()}

      <div style={{display:'flex',gap:8,alignItems:'center',justifyContent:'flex-end',marginBottom:14,flexWrap:'wrap'}}>
        <span style={{fontSize:11,color:'var(--dim)'}}>{scans.length} scan{scans.length===1?'':'s'}</span>
        {ImportButton}
      </div>

      <div style={{background:'var(--white)',border:'1px solid var(--border)',borderRadius:'var(--r2)',overflow:'hidden'}}>
        <div style={{display:'grid',gridTemplateColumns:'220px 80px 1fr auto',gap:20,padding:'8px 20px',background:'var(--bg)',borderBottom:'1px solid var(--border)',fontSize:9,fontWeight:700,color:'var(--dim)',textTransform:'uppercase',letterSpacing:'.09em'}}>
          <span>Date &amp; time / Scanner</span>
          <span>Packages</span>
          <span>Vulnerabilities</span>
          <span>Changes</span>
        </div>

        {scans.length === 0 && (
          <div style={{padding:'40px',textAlign:'center',fontSize:12,color:'var(--dim)'}}>No scans yet</div>
        )}
        {[...scans].reverse().map((scan, ri) => {
          const idx      = scans.length - 1 - ri
          const isLatest = idx === scans.length - 1
          const prevScan = idx > 0 ? scans[idx-1] : null
          return (
            <ScanRow
              key={scan.id}
              scan={scan}
              idx={idx}
              isActive={false}
              isLatest={isLatest}
              prevScan={prevScan}
              onClick={() => setOpenScanIdx(idx)}
              onDelete={auth?.can?.('PORTFOLIO_MANAGEMENT') ? () => {
                setDeleteScanIdx(idx)
              } : undefined}
            />
          )
        })}
      </div>
      <ConfirmDialog
        open={deleteScanIdx !== null}
        title="Delete SBOM scan?"
        message="This removes the stored scan snapshot and its findings. This action cannot be undone."
        confirmLabel="Delete scan"
        danger
        onCancel={() => setDeleteScanIdx(null)}
        onConfirm={() => { onDeleteScan?.(deleteScanIdx); setDeleteScanIdx(null) }}
      />
    </div>
  )
}
