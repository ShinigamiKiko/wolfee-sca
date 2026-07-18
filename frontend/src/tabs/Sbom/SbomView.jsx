import { useState } from 'react'
import PkgDetail from './PkgDetail'
import Section from './Section'

export default function SbomView({ project: p, onBack }) {
  const [selected, setSelected] = useState(null)
  const scanDone = p.st === 'scanned' && p.scanResults?.length > 0

  const findScan = c => (p.scanResults || []).find(d => d.pkg === c.name || c.name?.endsWith(`/${d.pkg}`) || c.name?.endsWith(`:${d.pkg}`) || d.purl === c.purl)
  const enriched = (p.components || []).map(c => ({ c, sd: findScan(c), rel: findScan(c)?.rel || c._sbomRel || 'unknown' }))

  const direct = enriched.filter(x => x.rel === 'direct')
  const transitive = enriched.filter(x => x.rel === 'transitive')
  const unknown = enriched.filter(x => x.rel !== 'direct' && x.rel !== 'transitive')

  if (selected) return <PkgDetail c={selected.c} sd={selected.sd} onBack={() => setSelected(null)} project={p}/>

  const scan = p._activeScan
  const prev = p._prevScan
  const SEV = { C:'#e0284a', H:'#d45a0a', M:'#b88a00', L:'#1a5fff' }

  return (
    <div>
      <button className="back-btn" onClick={onBack}>← All scans</button>

      {scanDone && scan && <div style={{ display:'flex', gap:8, marginBottom:16, flexWrap:'wrap', alignItems:'center' }}>
        <div style={{ padding:'8px 14px', borderRadius:'var(--r)', background:'var(--white)', border:'1px solid var(--border)', display:'flex', alignItems:'center', gap:10 }}><span style={{ fontSize:22, fontWeight:900, fontFamily:'var(--mono)', color:'var(--accent)' }}>{enriched.length}</span><div><div style={{ fontSize:10, fontWeight:700, color:'var(--dim)', textTransform:'uppercase' }}>Packages</div>{prev != null && enriched.length !== prev.pkgs && <div style={{ fontSize:10, fontFamily:'var(--mono)', fontWeight:700, color:enriched.length > prev.pkgs ? 'var(--crit)' : 'var(--safe)' }}>{enriched.length > prev.pkgs ? '+' : ''}{enriched.length - (prev.pkgs || 0)}</div>}</div></div>
        {scan.t > 0 && <div style={{ padding:'8px 14px', borderRadius:'var(--r)', background:'rgba(224,40,74,.06)', border:'1px solid rgba(224,40,74,.15)', display:'flex', alignItems:'center', gap:10 }}><span style={{ fontSize:22, fontWeight:900, fontFamily:'var(--mono)', color:'var(--crit)' }}>{scan.t}</span><div><div style={{ fontSize:10, fontWeight:700, color:'var(--dim)', textTransform:'uppercase' }}>CVEs</div>{prev?.t != null && <div style={{ fontSize:10, fontFamily:'var(--mono)', fontWeight:700, color:scan.t > (prev.t || 0) ? 'var(--crit)' : 'var(--safe)' }}>{scan.t > (prev.t || 0) ? '+' : ''}{scan.t - (prev.t || 0)}</div>}</div></div>}
        {['C','H','M','L'].map(k => scan.s?.[k] ? <div key={k} style={{ padding:'8px 14px', borderRadius:'var(--r)', background:`${SEV[k]}09`, border:`1px solid ${SEV[k]}22`, display:'flex', alignItems:'center', gap:8 }}><span style={{ fontSize:20, fontWeight:900, fontFamily:'var(--mono)', color:SEV[k] }}>{scan.s[k]}</span><div style={{ fontSize:10, fontWeight:700, color:SEV[k], textTransform:'uppercase' }}>{({ C:'Critical', H:'High', M:'Medium', L:'Low' })[k]}</div></div> : null)}
      </div>}

      {!scanDone && <div style={{ padding:'10px 16px', marginBottom:16, background:'rgba(26,95,255,.05)', border:'1px solid rgba(26,95,255,.12)', borderRadius:'var(--r)', fontSize:11, color:'var(--sub)' }}>SBOM imported — <b style={{ color:'var(--accent)' }}>{enriched.length}</b> packages. Automatic scan is running or pending.</div>}

      <Section kind="direct" items={direct} scanDone={scanDone} defaultOpen onSelect={setSelected} />
      <Section kind="transitive" items={transitive} scanDone={scanDone} defaultOpen={false} onSelect={setSelected} />
      <Section kind="unknown" items={unknown} scanDone={scanDone} defaultOpen={false} onSelect={setSelected} />
    </div>
  )
}
