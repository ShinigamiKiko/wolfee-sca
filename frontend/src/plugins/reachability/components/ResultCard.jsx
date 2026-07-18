import VulnFunctions from './VulnFunctions'
import { REACHABILITY_CFG } from '../constants'

export default function ResultCard({ r }) {
  const cfg = REACHABILITY_CFG[r.verdict] || REACHABILITY_CFG.UNKNOWN
  const hasFns = r.functions?.length > 0
  const hasChains = r.call_chains?.length > 0
  const usageSites = (r.call_chains || [])
    .filter(ch => ch?.file)
    .map(ch => ({ file: ch.file, line: ch.line || null }))
    .filter((v, i, arr) => arr.findIndex(x => x.file === v.file && x.line === v.line) === i)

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

      {(r.meta?.summary || r.meta?.description || r.meta?.fixed_version || r.meta?.fix_commit_time || r.meta?.fix_commit_title) && (
        <div style={{padding:'10px 16px',borderBottom:'1px solid var(--border)',background:'var(--card)'}}>
          <div style={{fontSize:10,fontWeight:700,color:'var(--dim)',textTransform:'uppercase',letterSpacing:'.08em',marginBottom:6}}>
            Vulnerability context
          </div>
          {r.meta?.summary && <div style={{fontSize:12,fontWeight:700,color:'var(--text)',marginBottom:4}}>Summary: {r.meta.summary}</div>}
          {r.meta?.description && <div style={{fontSize:11,color:'var(--sub)',lineHeight:1.5,marginBottom:6}}>{r.meta.description}</div>}
          <div style={{display:'flex',gap:12,flexWrap:'wrap',fontSize:10,color:'var(--dim)',fontFamily:'var(--mono)'}}>
            {r.meta?.published_at && <span>published: {r.meta.published_at}</span>}
            {r.meta?.modified_at && <span>updated: {r.meta.modified_at}</span>}
            {r.meta?.fixed_version && <span>fixed: {r.meta.fixed_version}</span>}
            {r.meta?.fix_commit_time && <span>fix commit at: {r.meta.fix_commit_time}</span>}
            {r.meta?.fix_commit_title && <span>fix commit: {r.meta.fix_commit_title}</span>}
          </div>
        </div>
      )}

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
            □ Not found code — no repo path provided or function signature not matched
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

      {usageSites.length > 0 && (
        <div style={{padding:'10px 16px',borderTop:'1px solid var(--border)',background:'var(--card)'}}>
          <div style={{fontSize:10,fontWeight:700,color:'var(--dim)',textTransform:'uppercase',letterSpacing:'.08em',marginBottom:8}}>
            Where library is used in code
          </div>
          <div style={{display:'grid',gap:6}}>
            {usageSites.map((s, i) => (
              <div key={`${s.file}:${s.line || 0}:${i}`} style={{fontFamily:'var(--mono)',fontSize:11,color:'var(--text)'}}>
                📄 {s.file}{s.line ? `:${s.line}` : ''}
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  )
}
