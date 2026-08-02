import { useDeferredValue, useMemo, useState } from 'react'
import VulnPanel from '../../components/VulnPanel'
import { VirtualTreeNodes } from './TreeNodes'
import { COL, allNodes, buildTree, indexNodes, visibleRows } from './helpers'
import './styles.scss'

export default function DepsTab({ project: p }) {
  const [q, setQ] = useState('')
  const [mode, setMode] = useState('all')
  const [openMap, setMap] = useState({})
  const [vulnNode, setVulnNode] = useState(null)
  const deferredQ = useDeferredValue(q)

  const tree = useMemo(() => {
    if (p.scanResults?.length) return buildTree(p.scanResults, p.components || [], p.sbomDeps || {}, p.sbomRoots || [])
    if (p.components?.length) return buildTree([], p.components, p.sbomDeps || {}, p.sbomRoots || [])
    return []
  }, [p.scanResults, p.components, p.sbomDeps, p.sbomRoots])

  const all = useMemo(() => allNodes(tree), [tree])
  const { nodeById } = useMemo(() => indexNodes(tree), [tree])
  const rows = useMemo(() => visibleRows(tree, deferredQ, mode, openMap), [tree, deferredQ, mode, openMap])
  const stats = useMemo(() => ({
    total: all.length,
    direct: all.filter(n => n.rel === 'direct').length,
    vuln: all.filter(n => n.cves > 0).length,
    toxic: all.filter(n => n.toxic).length,
    reach: all.filter(n => n.reach === 'REACHABLE').length,
    poc: all.filter(n => (n.vulns || []).some(v => v?.pocs?.length > 0)).length,
  }), [all])

  const toggle = id => setMap(prev => ({ ...prev, [id]: !prev[id] }))
  const applyMode = m => {
    setMode(m)
    if (m !== 'all') {
      const map = {}
      all.forEach(n => { map[n.id] = true })
      setMap(map)
    }
  }

  if (!p.components?.length && !p.scanResults?.length) return <div style={{padding:'60px',textAlign:'center',fontSize:12,color:'var(--dim)'}}>Import an SBOM to see the dependency tree</div>
  if (!tree.length) return <div style={{padding:'60px',textAlign:'center',fontSize:12,color:'var(--dim)'}}>No dependency graph found in this SBOM</div>

  const fbtn = (m, label, activeStyle = {}) => {
    const on = mode === m
    return (
      <button
        onClick={() => applyMode(m)}
        style={{height:34,padding:'0 12px',borderRadius:7,fontSize:12,fontWeight:600,cursor:'pointer',border:`1px solid ${on?'var(--accent)':'var(--border)'}`,
          background:on?'rgba(42,106,170,.08)':'var(--white)',color:on?'var(--accent)':'var(--sub)',transition:'all .12s',display:'flex',alignItems:'center',gap:5,whiteSpace:'nowrap',...(on ? activeStyle : {})}}
      >{label}</button>
    )
  }

  const nothingVisible = rows.length === 0

  return (
    <>
      <div>
        <div style={{display:'flex',alignItems:'center',gap:10,marginBottom:14,flexWrap:'wrap'}}>
          <div style={{position:'relative',flex:1,minWidth:200}}>
            <input type="text" value={q} onChange={e=>setQ(e.target.value)} placeholder="Search packages..."
              style={{width:'100%',height:34,padding:'0 12px 0 34px',border:'1px solid var(--border)',borderRadius:8,fontFamily:'var(--sans)',fontSize:12,color:'var(--text)',background:'var(--white)',outline:'none'}} />
          </div>
          {fbtn('all', `All (${stats.total})`)}
          {fbtn('direct', 'Direct only')}
          {fbtn('vuln', 'With CVEs', {border:'1px solid var(--crit)',background:'rgba(208,64,96,.07)',color:'var(--crit)'})}
          {fbtn('toxic', 'Toxic', {border:'1px solid #8b4513',background:'rgba(139,69,19,.07)',color:'#8b4513'})}
          {fbtn('reach', 'Reachable')}
          {fbtn('poc', 'With PoC', {border:'1px solid rgba(200,112,48,.4)',background:'rgba(200,112,48,.07)',color:'var(--high)'})}
        </div>

        {p.scanResults?.length > 0 && p.components?.length > 0 && stats.total > p.components.length && (
          <div style={{fontSize:11,color:'var(--sub)',marginBottom:10,padding:'8px 12px',background:'rgba(26,95,255,.05)',border:'1px solid rgba(26,95,255,.12)',borderRadius:8}}>
            ℹ SBOM contains <b style={{color:'var(--accent)'}}>{p.components.length}</b> packages · Scan resolved <b style={{color:'var(--accent)'}}>{stats.total - stats.direct}</b> additional transitive dependencies
          </div>
        )}

        <div style={{display:'flex',gap:10,marginBottom:14,flexWrap:'wrap'}}>
          {[
            {label:`${stats.direct} direct`, color:'var(--accent)'},
            {label:`${stats.total-stats.direct} transitive`, color:'var(--dim)'},
            {label:`${stats.vuln} with CVEs`, color:'var(--crit)'},
            {label:`${stats.poc} with PoC`, color:'var(--high)'},
            {label:`${stats.toxic} toxic`, color:'#8b4513'},
            {label:`${stats.reach} reachable`, color:'#d04060'},
          ].map(({label,color}) => (
            <div key={label} style={{display:'flex',alignItems:'center',gap:6,padding:'5px 12px',borderRadius:20,fontSize:11,fontWeight:700,background:'var(--card)',border:'1px solid var(--border)',color:'var(--sub)'}}>
              <span style={{width:7,height:7,borderRadius:'50%',background:color,display:'inline-block',flexShrink:0}} />
              {label}
            </div>
          ))}
        </div>

        <div style={{background:'var(--white)',border:'1px solid var(--border)',borderRadius:12,overflow:'hidden'}}>
          <div style={{display:'grid',gridTemplateColumns:'1fr 90px 120px 90px 60px',gap:8,padding:'8px 16px',background:'var(--card)',borderBottom:'1px solid var(--border)',fontSize:10,fontWeight:700,color:'var(--dim)',textTransform:'uppercase',letterSpacing:'.07em'}}>
            <span>Package</span><span>Type</span><span>CVEs</span><span>Reachable</span><span>Toxic</span>
          </div>
          {nothingVisible
            ? <div style={{padding:'48px',textAlign:'center',fontSize:12,color:'var(--dim)'}}>No packages match your filter.</div>
             : <VirtualTreeNodes rows={rows} onToggle={toggle} onVulnClick={node => {
                 const indexed = nodeById.get(node.id) || node
                 setVulnNode(indexed)
               }} />}
        </div>

        <div style={{display:'flex',gap:16,flexWrap:'wrap',marginTop:12,fontSize:11,color:'var(--sub)',alignItems:'center'}}>
          {['CRITICAL','HIGH','MEDIUM','LOW'].map(s => (
            <div key={s} style={{display:'flex',alignItems:'center',gap:5}}>
              <span style={{width:7,height:7,borderRadius:'50%',background:COL[s],display:'inline-block'}} />
              {s}
            </div>
          ))}
          <div style={{marginLeft:8}}>toxic</div>
          <div>Reachable · Not reachable · Unknown</div>
          <div style={{marginLeft:'auto',fontSize:10,color:'var(--dim)'}}>▶ click to expand/collapse</div>
        </div>
      </div>

      <VulnPanel node={vulnNode} onClose={() => setVulnNode(null)} />
    </>
  )
}
