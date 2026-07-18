import { useState } from 'react'

const CFG = {
  REACHABLE:     { icon:'●', label:'Reachable',           color:'var(--crit)',  bg:'rgba(208,64,96,.06)',  border:'rgba(208,64,96,.2)'  },
  NOT_REACHABLE: { icon:'○', label:'Not reachable',       color:'var(--safe)',  bg:'rgba(26,138,90,.06)',  border:'rgba(26,138,90,.2)'  },
  UNKNOWN:       { icon:'□', label:'Function not found',  color:'var(--dim)',   bg:'var(--card)',          border:'var(--border)'       },
}

function VulnFunctions({ fns }) {
  if (!fns?.length) return (
    <div style={{fontSize:11,color:'var(--dim)',fontStyle:'italic'}}>No function signature found in OSV / NVD / GitHub Advisory</div>
  )
  return (
    <div style={{display:'flex',flexWrap:'wrap',gap:6}}>
      {fns.map((f,i) => (
        <span key={i} style={{fontFamily:'var(--mono)',fontSize:11,background:'var(--card)',border:'1px solid var(--border)',borderRadius:6,padding:'3px 10px',color:'var(--text)'}}>
          {f.Package ? `${f.Package}::` : ''}<b>{f.Name}</b>
          {f.Source && <span style={{color:'var(--dim)',marginLeft:6,fontSize:10}}>{f.Source}</span>}
        </span>
      ))}
    </div>
  )
}

function ResultCard({ r }) {
  const cfg = CFG[r.verdict] || CFG.UNKNOWN
  const hasFns = r.functions?.length > 0
  const hasChains = r.call_chains?.length > 0

  return (
    <div style={{background:'var(--white)',border:`1px solid ${cfg.border}`,borderRadius:10,overflow:'hidden',marginBottom:8}}>
      <div style={{display:'flex',alignItems:'center',gap:12,padding:'12px 16px',background:cfg.bg}}>
        <span style={{fontSize:28,color:cfg.color,flexShrink:0,lineHeight:1}}>{cfg.icon}</span>
        <div style={{flex:1}}>
          <div style={{display:'flex',alignItems:'center',gap:8,flexWrap:'wrap'}}>
            <span style={{fontFamily:'var(--mono)',fontSize:13,fontWeight:700,color:'var(--accent)'}}>{r.cve}</span>
            <span style={{fontSize:11,fontWeight:700,color:cfg.color}}>{cfg.label}</span>
            {r.confidence && r.confidence !== 'n/a' && (
              <span style={{fontSize:10,color:'var(--dim)',background:'var(--white)',padding:'1px 7px',borderRadius:4,border:'1px solid var(--border)'}}>
                confidence: {r.confidence}
              </span>
            )}
          </div>
          {r.package && <div style={{fontSize:11,color:'var(--sub)',marginTop:2}}>package: {r.package}</div>}
        </div>
        {r.analyzers?.length > 0 && (
          <div style={{fontSize:10,color:'var(--dim)',flexShrink:0,textAlign:'right'}}>{r.analyzers.join(' · ')}</div>
        )}
      </div>

      <div style={{padding:'10px 16px',borderBottom: hasChains ? '1px solid var(--border)' : 'none'}}>
        <div style={{fontSize:10,fontWeight:700,color:'var(--dim)',textTransform:'uppercase',letterSpacing:'.08em',marginBottom:6}}>
          Vulnerable function
        </div>
        {hasFns
          ? <VulnFunctions fns={r.functions}/>
          : <span style={{fontSize:11,color:'var(--dim)',fontStyle:'italic'}}>Not identified in any database</span>
        }

        {hasFns && r.verdict === 'NOT_REACHABLE' && (
          <div style={{marginTop:8,fontSize:11,color:'var(--safe)',background:'rgba(26,138,90,.06)',border:'1px solid rgba(26,138,90,.2)',borderRadius:6,padding:'6px 10px'}}>
            ✓ Function found in DB but <b>not called</b> in your codebase
          </div>
        )}
        {hasFns && r.verdict === 'UNKNOWN' && !hasChains && (
          <div style={{marginTop:8,fontSize:11,color:'var(--dim)',background:'var(--card)',border:'1px solid var(--border)',borderRadius:6,padding:'6px 10px'}}>
            □ Not found in codebase — no repo path provided or function signature not matched
          </div>
        )}
      </div>

      {hasChains && (
        <div style={{padding:'10px 16px'}}>
          <div style={{fontSize:10,fontWeight:700,color:'var(--dim)',textTransform:'uppercase',letterSpacing:'.08em',marginBottom:8}}>
            Call chains ({r.call_chains.length})
          </div>
          {r.call_chains.map((ch,ci) => (
            <div key={ci} style={{background:'var(--card)',border:'1px solid var(--border)',borderRadius:7,padding:'8px 12px',marginBottom:6,fontFamily:'var(--mono)',fontSize:12}}>
              <div style={{fontWeight:700,marginBottom:4}}>{(ch.chain||[]).join(' → ')}</div>
              {ch.file && (
                <div style={{fontSize:11,color:'var(--sub)'}}>
                  📄 {ch.file}{ch.line > 0 ? `:${ch.line}` : ''}
                </div>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  )
}

export default function ReachTab({ project: p }) {
  const [repoPath, setRepoPath] = useState('')
  const [repoUrl,  setRepoUrl]  = useState('')
  const [results,  setResults]  = useState(null)
  const [loading,  setLoading]  = useState(false)
  const [err,      setErr]      = useState(null)

  if (p.st !== 'scanned' || !p.scanResults?.length) return (
    <div style={{padding:'60px',textAlign:'center',fontSize:12,color:'var(--dim)'}}>
      Run a scan first to enable reachability analysis
    </div>
  )

  const allVulns = p.scanResults.flatMap(d =>
    (d.vulns||[]).map(v => ({ cve: v.cve||v.id, package: d.pkg, version: d.ver, functions:[] }))
  )

  const analyze = async () => {
    if (!repoPath.trim() && !repoUrl.trim()) { setErr('Enter a repo path or URL'); return }
    setLoading(true); setErr(null); setResults(null)
    try {
      const body = { vulns: allVulns }
      if (repoPath.trim()) body.repo_path = repoPath.trim()
      else body.repo_url = repoUrl.trim()

      const reqId = `ui-reach-tab-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`
      const res = await fetch('/api/reachability', {
        method:'POST', headers:{'Content-Type':'application/json', 'X-Request-ID': reqId}, body:JSON.stringify(body)
      })
      if (!res.ok) { const e = await res.json().catch(()=>({})); throw new Error(e.error||`HTTP ${res.status}`) }
      const data = await res.json()
      setResults(data.results || [])
    } catch(e) { setErr(e.message) }
    finally { setLoading(false) }
  }

  const reachable    = results?.filter(r => r.verdict === 'REACHABLE')     || []
  const notReachable = results?.filter(r => r.verdict === 'NOT_REACHABLE') || []
  const unknown      = results?.filter(r => r.verdict === 'UNKNOWN')       || []

  return (
    <div style={{paddingTop:8}}>
      <div style={{background:'var(--white)',border:'1px solid var(--border)',borderRadius:12,padding:'16px 20px',marginBottom:14}}>
        <div style={{fontSize:10,fontWeight:700,color:'var(--dim)',textTransform:'uppercase',letterSpacing:'.08em',marginBottom:10}}>
          Repository to analyze
        </div>
        <div style={{display:'flex',gap:8,marginBottom:8}}>
          <input value={repoPath} onChange={e=>setRepoPath(e.target.value)} placeholder="/projects/my-repo  (local path inside container)"
            style={{flex:1,height:34,padding:'0 12px',border:'1px solid var(--border)',borderRadius:7,fontFamily:'var(--mono)',fontSize:12,color:'var(--text)',background:'var(--card)',outline:'none'}}
            onFocus={e=>e.target.style.borderColor='var(--accent)'} onBlur={e=>e.target.style.borderColor='var(--border)'}
            onKeyDown={e=>e.key==='Enter'&&analyze()}/>
        </div>
        <div style={{display:'flex',gap:8}}>
          <input value={repoUrl} onChange={e=>setRepoUrl(e.target.value)} placeholder="https://github.com/org/repo  (git clone)"
            style={{flex:1,height:34,padding:'0 12px',border:'1px solid var(--border)',borderRadius:7,fontFamily:'var(--mono)',fontSize:12,color:'var(--text)',background:'var(--card)',outline:'none'}}
            onFocus={e=>e.target.style.borderColor='var(--accent)'} onBlur={e=>e.target.style.borderColor='var(--border)'}
            onKeyDown={e=>e.key==='Enter'&&analyze()}/>
          <button className="btn btn-accent" onClick={analyze} disabled={loading} style={{flexShrink:0}}>
            {loading ? <><span className="spin-ico">↻</span> Analyzing…</> : '▶ Analyze'}
          </button>
        </div>
        {err && <div style={{fontSize:11,color:'var(--crit)',marginTop:8}}>⚠ {err}</div>}
        <div style={{fontSize:11,color:'var(--dim)',marginTop:8}}>
          {allVulns.length} CVEs to analyze · without repo path — shows vulnerable functions only (no code search)
        </div>
      </div>

      {!results && !loading && (
        <div style={{background:'var(--white)',border:'1px solid var(--border)',borderRadius:12,overflow:'hidden'}}>
          <div style={{padding:'9px 16px',background:'var(--card)',borderBottom:'1px solid var(--border)',fontSize:10,fontWeight:700,color:'var(--dim)',textTransform:'uppercase',letterSpacing:'.08em'}}>
            Vulnerable functions from databases
          </div>
          {p.scanResults.flatMap(d => d.vulns||[]).map((v,i) => (
            <div key={i} style={{display:'flex',alignItems:'center',gap:12,padding:'10px 16px',borderBottom:'1px solid var(--border)'}}>
              <span style={{fontFamily:'var(--mono)',fontSize:12,fontWeight:700,color:'var(--accent)',minWidth:160}}>{v.cve||v.id}</span>
              <span style={{fontSize:11,color:'var(--dim)',fontStyle:'italic'}}>
                — run analysis to extract function signatures
              </span>
            </div>
          ))}
        </div>
      )}

      {results && (
        <div>
          <div style={{display:'grid',gridTemplateColumns:'1fr 1fr 1fr',gap:10,marginBottom:14}}>
            {[
              {label:'Reachable',    num:reachable.length,    color:'var(--crit)'},
              {label:'Not reachable',num:notReachable.length, color:'var(--safe)'},
              {label:'Not found',    num:unknown.length,      color:'var(--dim)'},
            ].map(s => (
              <div key={s.label} style={{background:'var(--white)',border:'1px solid var(--border)',borderRadius:10,padding:'12px 16px',textAlign:'center'}}>
                <div style={{fontFamily:'var(--mono)',fontSize:28,fontWeight:700,color:s.color,lineHeight:1,marginBottom:4}}>{s.num}</div>
                <div style={{fontSize:11,color:'var(--sub)'}}>{s.label}</div>
              </div>
            ))}
          </div>

          {[...reachable, ...notReachable, ...unknown].map((r,i) => <ResultCard key={i} r={r}/>)}
        </div>
      )}
    </div>
  )
}
