import { useState } from 'react'
import ResultCard from './components/ResultCard'

const POLICY_PRESETS = {
  strict: {
    label: 'Strict',
    policy: { failOnReachable: true, failOnUnknown: true, minConfidence: 'low' },
    desc: 'Блокирует при любом reachable и любом unknown.',
  },
  balanced: {
    label: 'Balanced',
    policy: { failOnReachable: true, failOnUnknown: false, minConfidence: 'medium' },
    desc: 'Блокирует только reachable средней/высокой уверенности.',
  },
  permissive: {
    label: 'Permissive',
    policy: { failOnReachable: true, failOnUnknown: false, minConfidence: 'high' },
    desc: 'Блокирует только reachable высокой уверенности.',
  },
}

export default function ReachTab({ project: p, selectedVuln }) {
  const [repoPath, setRepoPath] = useState('')
  const [selectedKey, setSelectedKey] = useState('')
  const [results,  setResults]  = useState(null)
  const [summary,  setSummary]  = useState(null)
  const [policy,   setPolicy]   = useState({ failOnReachable:false, failOnUnknown:false, minConfidence:'medium' })
  const [preset,   setPreset]   = useState('balanced')
  const [policyViolation, setPolicyViolation] = useState(null)
  const [loading,  setLoading]  = useState(false)
  const [err,      setErr]      = useState(null)

  if (p.st !== 'scanned' || !p.scanResults?.length) return (
    <div style={{padding:'60px',textAlign:'center',fontSize:12,color:'var(--dim)'}}>
      Run a scan first to enable reachability analysis
    </div>
  )

  const selectedVulnBanner = selectedVuln ? (
    <div style={{marginBottom:12,padding:'10px 14px',borderRadius:8,background:'rgba(42,106,170,.06)',border:'1px solid rgba(42,106,170,.2)',fontSize:11,color:'var(--sub)',display:'flex',alignItems:'center',gap:10}}>
      <span style={{fontFamily:'var(--mono)',fontSize:12,fontWeight:700,color:'var(--accent)'}}>{selectedVuln.vuln?.cve || selectedVuln.vuln?.id}</span>
      <span>→ Analyzing reachability for this CVE. Enter repo path below and click Analyze.</span>
    </div>
  ) : null

  const allVulns = p.scanResults.flatMap(d =>
    (d.vulns||[]).map(v => ({
      key: `${d.pkg}@${d.ver}::${v.cve||v.id}`,
      label: `${v.cve||v.id} • ${d.pkg}${d.ver ? `@${d.ver}` : ''}`,
      vuln: { cve: v.cve||v.id, package: d.pkg, version: d.ver, functions: v.functions || [] },
    }))
  )

  const analyze = async () => {
    if (!repoPath.trim()) { setErr('Enter a local repo path'); return }
    const selected = allVulns.find(x => x.key === selectedKey) || allVulns[0]
    if (!selected) { setErr('No vulnerabilities to analyze'); return }
    setLoading(true); setErr(null); setResults(null); setSummary(null); setPolicyViolation(null)
    try {
      const body = { vulns: [selected.vuln], repo_path: repoPath.trim() }
      body.fail_on_reachable = policy.failOnReachable
      body.fail_on_unknown = policy.failOnUnknown
      body.min_confidence_to_fail = policy.minConfidence

      const reqId = `ui-reach-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`
      const res = await fetch('/api/reachability', {
        method:'POST', headers:{'Content-Type':'application/json', 'X-Request-ID': reqId}, body:JSON.stringify(body)
      })
      const data = await res.json()
      setResults(data.results || [])
      setSummary(data.summary || null)
      if (data.policy_violation) {
        setPolicyViolation(data.policy_reason || 'Policy violation')
      }
      if (!res.ok && !data.policy_violation) {
        const rawErr = data.error || `HTTP ${res.status}`
        if (/repo_path/i.test(rawErr)) throw new Error('Unable to analyze selected repository path')
        throw new Error(rawErr)
      }
    } catch(e) {
      const msg = e?.message || 'Reachability analysis failed'
      setErr(/repo_path/i.test(msg) ? 'Unable to analyze selected repository path' : msg)
    }
    finally { setLoading(false) }
  }

  const reachable    = results?.filter(r => r.verdict === 'REACHABLE')     || []
  const notReachable = results?.filter(r => r.verdict === 'NOT_REACHABLE') || []
  const unknown      = results?.filter(r => r.verdict === 'UNKNOWN')       || []
  const s = summary || { reachable: reachable.length, not_reachable: notReachable.length, unknown: unknown.length }

  return (
    <div style={{paddingTop:8}}>
      {selectedVulnBanner}
      <div style={{background:'var(--white)',border:'1px solid var(--border)',borderRadius:12,padding:'16px 20px',marginBottom:14}}>
        <div style={{fontSize:10,fontWeight:700,color:'var(--dim)',textTransform:'uppercase',letterSpacing:'.08em',marginBottom:10}}>
          Repository to analyze
        </div>
        <div style={{display:'flex',gap:8,marginBottom:8}}>
          <select
            value={selectedKey || allVulns[0]?.key || ''}
            onChange={e=>setSelectedKey(e.target.value)}
            style={{flex:1,height:34,padding:'0 10px',border:'1px solid var(--border)',borderRadius:7,fontSize:12,color:'var(--text)',background:'var(--card)',outline:'none'}}
          >
            {allVulns.map(v => <option key={v.key} value={v.key}>{v.label}</option>)}
          </select>
        </div>
        <div style={{display:'flex',gap:8,marginBottom:8}}>
          <input value={repoPath} onChange={e=>setRepoPath(e.target.value)} placeholder="/projects/my-repo  (local path inside container)"
            style={{flex:1,height:34,padding:'0 12px',border:'1px solid var(--border)',borderRadius:7,fontFamily:'var(--mono)',fontSize:12,color:'var(--text)',background:'var(--card)',outline:'none'}}
            onFocus={e=>e.target.style.borderColor='var(--accent)'} onBlur={e=>e.target.style.borderColor='var(--border)'}
            onKeyDown={e=>e.key==='Enter'&&analyze()}/>
          <div style={{flex:1,fontSize:11,color:'var(--dim)',padding:'8px 10px',border:'1px dashed var(--border)',borderRadius:7,background:'var(--card)'}}>
            Only local project code is analyzed via <b>repo_path</b> (no GitHub clone URL).
          </div>
          <button className="btn btn-accent" onClick={analyze} disabled={loading} style={{flexShrink:0}}>
            {loading ? <><span className="spin-ico">↻</span> Analyzing…</> : '▶ Analyze'}
          </button>
        </div>
        {err && <div style={{fontSize:11,color:'var(--crit)',marginTop:8}}>⚠ {err}</div>}
        {policyViolation && <div style={{fontSize:11,color:'var(--crit)',marginTop:8,fontWeight:700}}>🚫 Policy: {policyViolation}</div>}
        <div style={{fontSize:11,color:'var(--dim)',marginTop:8}}>
          1 CVE analyzed per run, inside selected project path only.
        </div>
        <div style={{display:'grid',gridTemplateColumns:'1fr 1fr 160px',gap:8,marginTop:10}}>
          <label style={{display:'flex',alignItems:'center',gap:6,fontSize:11,color:'var(--sub)'}}>
            <input type="checkbox" checked={policy.failOnReachable} onChange={e=>setPolicy(v=>({...v,failOnReachable:e.target.checked}))}/>
            Fail on reachable
          </label>
          <label style={{display:'flex',alignItems:'center',gap:6,fontSize:11,color:'var(--sub)'}}>
            <input type="checkbox" checked={policy.failOnUnknown} onChange={e=>setPolicy(v=>({...v,failOnUnknown:e.target.checked}))}/>
            Fail on unknown
          </label>
          <select value={policy.minConfidence} onChange={e=>setPolicy(v=>({...v,minConfidence:e.target.value}))}
            style={{height:28,border:'1px solid var(--border)',borderRadius:6,background:'var(--white)',fontSize:11,color:'var(--sub)',padding:'0 8px'}}>
            <option value="low">min confidence: low</option>
            <option value="medium">min confidence: medium</option>
            <option value="high">min confidence: high</option>
          </select>
        </div>
        <div style={{marginTop:10,borderTop:'1px solid var(--border)',paddingTop:10}}>
          <div style={{fontSize:10,fontWeight:700,color:'var(--dim)',textTransform:'uppercase',letterSpacing:'.08em',marginBottom:6}}>
            Policy presets
          </div>
          <div style={{display:'flex',gap:6,marginBottom:6}}>
            {Object.entries(POLICY_PRESETS).map(([key, pz]) => (
              <button
                key={key}
                className="btn btn-outline"
                style={{height:26,fontSize:11,padding:'0 10px',borderColor:preset===key?'var(--accent)':'var(--border)',color:preset===key?'var(--accent)':'var(--sub)'}}
                onClick={() => { setPreset(key); setPolicy(pz.policy) }}
              >
                {pz.label}
              </button>
            ))}
          </div>
          <div style={{fontSize:11,color:'var(--sub)'}}>
            <b>{POLICY_PRESETS[preset].label}:</b> {POLICY_PRESETS[preset].desc}
          </div>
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
              {label:'Reachable',    num:s.reachable ?? reachable.length,    color:'var(--crit)'},
              {label:'Not reachable',num:s.not_reachable ?? notReachable.length, color:'var(--safe)'},
              {label:'Not found',    num:s.unknown ?? unknown.length,      color:'var(--dim)'},
            ].map(s => (
              <div key={s.label} style={{background:'var(--white)',border:'1px solid var(--border)',borderRadius:10,padding:'12px 16px',textAlign:'center'}}>
                <div style={{fontFamily:'var(--mono)',fontSize:28,fontWeight:700,color:s.color,lineHeight:1,marginBottom:4}}>{s.num}</div>
                <div style={{fontSize:11,color:'var(--sub)'}}>{s.label}</div>
              </div>
            ))}
          </div>

          {[...reachable, ...notReachable, ...unknown].map((r,i) => <ResultCard key={i} r={r}/>) }
        </div>
      )}
    </div>
  )
}
