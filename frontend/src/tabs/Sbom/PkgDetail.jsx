import { BG, COL, cveOf, getLicense, licenseRisk, normSeverity } from './helpers'

const detailBackBtnStyle = { marginBottom:18, lineHeight:1 }
const detailBackArrowStyle = { display:'inline-flex', alignItems:'center', justifyContent:'center', transform:'translateY(-1px)' }

function buildChain(pkgName, pkgRef, project) {
  const sbomDeps   = project?.sbomDeps || {}
  const components = project?.components || []

  const refToName = {}
  const nameToRef = {}
  components.forEach(c => {
    if (c['bom-ref']) { refToName[c['bom-ref']] = c.name; nameToRef[c.name] = c['bom-ref'] }
  })

  const targetRef = pkgRef || nameToRef[pkgName] || pkgName

  const parentMap = {}
  Object.entries(sbomDeps).forEach(([parentRef, children]) => {
    ;(children || []).forEach(childRef => {
      if (!parentMap[childRef]) parentMap[childRef] = new Set()
      parentMap[childRef].add(parentRef)
    })
  })

  const directRefs = new Set(
    components.filter(c => c._sbomRel === 'direct' && c['bom-ref']).map(c => c['bom-ref'])
  )

  const chainRefs = [targetRef]
  const visited   = new Set([targetRef])
  let   cur       = targetRef

  for (let i = 0; i < 20; i++) {
    const parents = [...(parentMap[cur] || [])]
    if (!parents.length) break
    const next = parents.find(p => directRefs.has(p)) || parents[0]
    if (visited.has(next)) break
    chainRefs.unshift(next); visited.add(next)
    if (directRefs.has(next)) break
    cur = next
  }

  const chain   = chainRefs.map(ref => refToName[ref] || ref)
  const rootRef = chainRefs[0]
  const rootComp = components.find(c => c['bom-ref'] === rootRef)
  return { chain, root: chain[0], rootVer: rootComp?.version || '' }
}

export default function PkgDetail({ c, sd, onBack, project }) {
  const vulns = sd?.vulns || []
  const cveVulns = vulns.filter(v => cveOf(v))
  const rel = sd?.rel || c._sbomRel
  const licInfo = licenseRisk(getLicense(c, sd))
  const showMalwareDescriptionRow = sd?.malware?.found && cveVulns.length === 0

  return (
    <div>
      <button className="back-btn" onClick={onBack} style={detailBackBtnStyle}>
        <span style={detailBackArrowStyle}>←</span>
        <span>All packages</span>
      </button>
      <div style={{ background:'var(--white)', border:'1px solid var(--border)', borderRadius:'var(--r2)', overflow:'hidden' }}>
        <div style={{ padding:'16px 20px', borderBottom:'1px solid var(--border)', display:'flex', alignItems:'center', gap:10, flexWrap:'wrap' }}>
          <div style={{ flex:1 }}><div style={{ fontWeight:800, fontSize:16 }}>{c.name}</div><div style={{ fontFamily:'var(--mono)', fontSize:12, color:'var(--dim)', marginTop:2 }}>{c.version}</div></div>
          {rel && <span style={{ fontSize:11, fontWeight:700, padding:'3px 10px', borderRadius:6, background:rel === 'direct' ? 'rgba(26,95,255,.08)' : 'var(--bg)', color:rel === 'direct' ? 'var(--accent)' : 'var(--dim)', border:'1px solid var(--border)' }}>{rel}</span>}
          {licInfo && <span style={{ fontSize:10, fontWeight:700, padding:'2px 9px', borderRadius:5, background:licInfo.bg, color:licInfo.color, border:`1px solid ${licInfo.border}` }}>{licInfo.label}</span>}
          {sd?.toxic?.found && <span style={{ fontSize:11, fontWeight:700, padding:'3px 10px', borderRadius:6, background:'rgba(224,40,74,.08)', color:'var(--crit)', border:'1px solid rgba(224,40,74,.2)' }}>Toxic</span>}
          {sd?.malware?.found && <span title={(sd.malware.sources||[]).map(s=>s.name).join(', ')} style={{ fontSize:11, fontWeight:700, padding:'3px 10px', borderRadius:6, background:'rgba(224,40,74,.14)', color:'var(--crit)', border:'1px solid var(--crit)' }}>Malware{sd.malware.discrepancy?` · ${sd.malware.discrepancy}`:''}</span>}
        </div>

        {c.purl && <div style={{ padding:'8px 20px', borderBottom:'1px solid var(--border)', fontSize:11, fontFamily:'var(--mono)', color:'var(--dim)' }}>{c.purl}</div>}

        {(sd?.rel || c._sbomRel) === 'transitive' && (() => {
          const { chain, root, rootVer } = buildChain(c.name, c['bom-ref'] || c._sbomRef, project)
          if (chain.length <= 1) return null
          return (
            <div style={{ borderBottom:'1px solid rgba(10,158,126,.2)', background:'rgba(10,158,126,.03)' }}>
              <div style={{ padding:'12px 20px' }}>
                <div style={{ fontSize:10, fontWeight:700, textTransform:'uppercase', letterSpacing:'.08em', color:'var(--dim)', marginBottom:10 }}>Introduced by</div>
                <div style={{ display:'flex', alignItems:'center', flexWrap:'wrap', gap:6, marginBottom:12 }}>
                  {chain.map((name, i) => {
                    const isRoot = i === 0; const isTarget = i === chain.length - 1
                    return (
                      <span key={i} style={{ display:'flex', alignItems:'center', gap:6 }}>
                        <span style={{
                          fontFamily:'var(--mono)', fontSize:12, fontWeight:isRoot||isTarget?700:400,
                          padding:'3px 10px', borderRadius:6,
                          background: isRoot?'rgba(10,158,126,.1)':isTarget?'rgba(208,64,96,.08)':'var(--card)',
                          color: isRoot?'var(--safe)':isTarget?'var(--crit)':'var(--sub)',
                          border:`1px solid ${isRoot?'rgba(10,158,126,.3)':isTarget?'rgba(208,64,96,.25)':'var(--border)'}`,
                        }}>{name}</span>
                        {i < chain.length-1 && <span style={{ color:'var(--dim)', fontSize:13 }}>→</span>}
                      </span>
                    )
                  })}
                </div>
                {root && root !== c.name && (
                  <div style={{ display:'flex', alignItems:'flex-start', gap:10, padding:'10px 14px', borderRadius:8, background:'rgba(10,158,126,.08)', border:'1px solid rgba(10,158,126,.28)' }}>
                    <span style={{ fontSize:15, flexShrink:0, color:'var(--safe)' }}>↑</span>
                    <div style={{ fontSize:12, color:'var(--ink)', lineHeight:1.6 }}>
                      Update <span style={{ fontFamily:'var(--mono)', fontWeight:700, color:'var(--safe)' }}>{root}</span>
                      {rootVer && <span style={{ fontFamily:'var(--mono)', color:'var(--dim)', fontSize:11 }}> ({rootVer})</span>}
                      {' '}to its latest stable version — this will update{' '}
                      <span style={{ fontFamily:'var(--mono)', fontWeight:700, color:'var(--crit)' }}>{c.name}</span>
                      {' '}transitively.
                    </div>
                  </div>
                )}
              </div>
            </div>
          )
        })()}
        {sd?.toxic?.found && <div style={{ padding:'12px 20px', borderBottom:'1px solid var(--border)', background:'rgba(224,40,74,.03)', borderLeft:'3px solid var(--crit)' }}><div style={{ fontSize:11, fontWeight:700, color:'var(--crit)', marginBottom:4 }}>{sd.toxic.problemType}</div><div style={{ fontSize:12, color:'var(--sub)', lineHeight:1.6 }}>{sd.toxic.description}</div></div>}
        {sd?.malware?.found && <div style={{ padding:'12px 20px', borderBottom:'1px solid var(--border)', background:'rgba(224,40,74,.06)', borderLeft:'3px solid var(--crit)' }}>
          <div style={{ fontSize:11, fontWeight:700, color:'var(--crit)', marginBottom:4 }}>Malicious package — {sd.malware.id || 'unknown ID'}</div>
          {sd.malware.summary && <div style={{ fontSize:12, color:'var(--sub)', lineHeight:1.6 }}>{sd.malware.summary}</div>}
          {(sd.malware.sources||[]).length > 0 && <div style={{ fontSize:10, color:'var(--dim)', marginTop:6 }}>Sources: {(sd.malware.sources||[]).map(s => `${s.name}${s.id?` (${s.id})`:''}`).join(' · ')}{sd.malware.discrepancy ? ` — only in ${sd.malware.discrepancy.replace('only-','')}` : ''}</div>}
          {sd.malware.reference && <div style={{ fontSize:11, marginTop:4 }}><a href={sd.malware.reference} target="_blank" rel="noreferrer" style={{ color:'var(--accent)' }}>{sd.malware.reference}</a></div>}
        </div>}

        <div style={{ padding:'10px 20px', background:'var(--bg)', borderBottom:'1px solid var(--border)', fontSize:10, fontWeight:700, color:'var(--dim)', textTransform:'uppercase', letterSpacing:'.08em' }}>{cveVulns.length} Vulnerabilit{cveVulns.length === 1 ? 'y' : 'ies'}</div>

        {cveVulns.length === 0 && !showMalwareDescriptionRow ? <div style={{ padding:'28px', textAlign:'center', fontSize:12, color:'var(--safe)' }}>✓ No vulnerabilities</div> : <>
          {showMalwareDescriptionRow && (
            <div style={{ display:'flex', alignItems:'center', gap:10, padding:'11px 20px', borderBottom:cveVulns.length > 0 ? '1px solid var(--border)' : 'none' }}>
              <div style={{ width:3, height:26, borderRadius:2, background:'var(--crit)', flexShrink:0 }} />
              <div style={{ flex:1 }}>
                <div style={{ display:'flex', alignItems:'center', gap:8, flexWrap:'wrap' }}>
                  <span style={{ fontSize:10, fontWeight:700, padding:'2px 6px', borderRadius:4, background:'rgba(224,40,74,.14)', color:'var(--crit)', border:'1px solid var(--crit)' }}>Malware</span>
                  <span style={{ fontSize:10, fontWeight:700, padding:'2px 7px', borderRadius:4, background:'var(--card)', color:'var(--sub)', border:'1px solid var(--border)' }}>Description</span>
                  {sd?.malware?.reference && <a href={sd.malware.reference} target="_blank" rel="noreferrer" style={{ fontFamily:'var(--mono)', fontSize:10, fontWeight:700, color:'var(--accent)' }}>Advisory ↗</a>}
                </div>
                <div style={{ fontSize:11, color:'var(--sub)', marginTop:2 }}>{sd?.malware?.summary || 'This package is flagged as malware.'}</div>
              </div>
            </div>
          )}
          {cveVulns.map((v, i) => {
          const sc = normSeverity(v)
          const cve = cveOf(v)
          return <div key={i} style={{ display:'flex', alignItems:'center', gap:10, padding:'11px 20px', borderBottom:i < cveVulns.length - 1 ? '1px solid var(--border)' : 'none' }}><div style={{ width:3, height:26, borderRadius:2, background:COL[sc] || 'var(--dim)', flexShrink:0 }} /><div style={{ flex:1 }}><div style={{ display:'flex', alignItems:'center', gap:8, flexWrap:'wrap' }}>{cve && <a href={`https://nvd.nist.gov/vuln/detail/${cve}`} target="_blank" rel="noreferrer" style={{ fontFamily:'var(--mono)', fontSize:12, fontWeight:700, color:'var(--accent)' }}>{cve}</a>}<span style={{ fontSize:10, fontWeight:700, padding:'2px 7px', borderRadius:4, background:BG[sc] || BG.UNKNOWN, color:COL[sc] || COL.UNKNOWN }}>{sc}</span>{v.inKev && <span style={{ fontSize:10, fontWeight:700, padding:'2px 6px', borderRadius:4, background:'rgba(224,40,74,.1)', color:'var(--crit)', border:'1px solid rgba(224,40,74,.2)' }}>KEV</span>}{v.isMalware && <span title={v.malwareRef||''} style={{ fontSize:10, fontWeight:700, padding:'2px 6px', borderRadius:4, background:'rgba(224,40,74,.14)', color:'var(--crit)', border:'1px solid var(--crit)' }}>Malware</span>}{v.pocs?.length > 0 && <span style={{ fontSize:10, fontWeight:700, padding:'2px 6px', borderRadius:4, background:'rgba(212,90,10,.1)', color:'var(--high)', border:'1px solid rgba(212,90,10,.2)' }}>PoC</span>}{v.fix && <span style={{ fontFamily:'var(--mono)', fontSize:10, padding:'2px 7px', borderRadius:4, background:'rgba(10,158,126,.08)', color:'var(--safe)', border:'1px solid rgba(10,158,126,.2)' }}>→ {v.fix}</span>}</div><div style={{ fontSize:11, color:'var(--sub)', marginTop:2 }}>{v.summary}</div></div></div>
        })}
        </>}
      </div>
    </div>
  )
}
