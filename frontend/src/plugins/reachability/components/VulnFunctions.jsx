export default function VulnFunctions({ fns }) {
  if (!fns?.length) return (
    <div style={{fontSize:11,color:'var(--dim)',fontStyle:'italic'}}>No function signature found in OSV / NVD / GitHub Advisory</div>
  )
  return (
    <div style={{display:'grid',gap:8}}>
      {fns.map((f,i) => (
        <div key={i} style={{fontFamily:'var(--mono)',fontSize:11,background:'var(--card)',border:'1px solid var(--border)',borderRadius:6,padding:'8px 10px',color:'var(--text)'}}>
          <div>
            {f.Package ? `${f.Package}::` : ''}<b>{f.API || f.Name}</b>
            {f.Source && <span style={{color:'var(--dim)',marginLeft:6,fontSize:10}}>{f.Source}</span>}
          </div>
          {(f.ClassName || f.FunctionName || f.Arguments?.length || f.Description || f.Role || f.Confidence || f.PatchURL || f.HunkHeader || f.Excerpt || f.CanonicalAPI || f.Score !== undefined) && (
            <div style={{marginTop:6,fontSize:10,color:'var(--sub)',display:'grid',gap:2}}>
              {f.API && <div>api: {f.API}</div>}
              {f.CanonicalAPI && <div>canonical_api: {f.CanonicalAPI}</div>}
              {f.ClassName && <div>class: {f.ClassName}</div>}
              {f.FunctionName && <div>function: {f.FunctionName}</div>}
              {f.Arguments?.length > 0 && <div>args: {f.Arguments.join(', ')}</div>}
              {f.Role && <div>role: {f.Role}</div>}
              {f.Confidence && <div>confidence: {f.Confidence}</div>}
              {f.Score !== undefined && <div>score: {Number(f.Score).toFixed(2)}</div>}
              {f.PatchURL && (
                <div>
                  patch:{' '}
                  <a href={f.PatchURL} target="_blank" rel="noreferrer" style={{color:'var(--accent)'}}>
                    open fix
                  </a>
                </div>
              )}
              {f.HunkHeader && <div>hunk: {f.HunkHeader}</div>}
              {f.Description && (
                <div style={{marginTop:4,padding:'6px 8px',background:'var(--white)',border:'1px solid var(--border)',borderRadius:5,color:'var(--text)'}}>
                  <b>fix context:</b> {f.Description}
                </div>
              )}
              {f.Excerpt && (
                <div style={{marginTop:4}}>
                  <div style={{fontSize:10,fontWeight:700,color:'var(--dim)',marginBottom:3}}>patch excerpt</div>
                  <pre style={{margin:0,whiteSpace:'pre-wrap',fontFamily:'var(--mono)',fontSize:10,background:'var(--white)',border:'1px solid var(--border)',borderRadius:5,padding:'6px 8px',color:'var(--text)'}}>{f.Excerpt}</pre>
                </div>
              )}
            </div>
          )}
        </div>
      ))}
    </div>
  )
}
