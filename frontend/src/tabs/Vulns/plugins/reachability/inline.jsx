import { REACH_CFG, highlight, splitSite, verdictFor } from './ui.jsx'


export default function ReachInline({ vuln }) {
  const reachable = vuln?.reachable || ''
  const callSite  = vuln?.callSite  || ''
  const callLine  = vuln?.callLine  || ''
  const aliases   = Array.isArray(vuln?.aliases) ? vuln.aliases : []

  const reachLower = reachable.toLowerCase()
  const isUnreachable = reachLower === 'unreachable' || reachLower === 'dead'

  if (!reachable && !callSite && !callLine && !aliases.length) {
    return (
      <div style={{ background: 'var(--white)', border: '1px solid var(--border)', borderRadius: 12, padding: '28px 20px', textAlign: 'center' }}>
        <div style={{ fontSize: 28, color: 'var(--dim)', marginBottom: 8 }}>□</div>
        <div style={{ fontSize: 14, fontWeight: 700, color: 'var(--sub)', marginBottom: 4 }}>No per-CVE reachability</div>
        <div style={{ fontSize: 12, color: 'var(--dim)', lineHeight: 1.6 }}>
          The SBOM has no call-site analysis for this specific vulnerability.
          Package-level usage is shown on the library row in the Vulns list.
        </div>
      </div>
    )
  }

  if (isUnreachable) {
    return (
      <div style={{ background: 'var(--white)', border: '1px solid rgba(26,138,90,.3)', borderRadius: 12, padding: '40px 20px', textAlign: 'center', background: 'rgba(26,138,90,.04)' }}>
        <div style={{ fontSize: 48, color: 'var(--safe)', marginBottom: 10, lineHeight: 1 }}>✓</div>
        <div style={{ fontSize: 18, fontWeight: 800, color: 'var(--safe)', marginBottom: 6 }}>Unreachable</div>
        <div style={{ fontSize: 12, color: 'var(--sub)', lineHeight: 1.6 }}>
          The vulnerable function is not called in your codebase — risk is significantly reduced.
        </div>
        {aliases.length > 0 && (
          <div style={{ marginTop: 18, display: 'flex', justifyContent: 'center', gap: 6, flexWrap: 'wrap' }}>
            {aliases.map((a, i) => (
              <span key={i} style={{ fontFamily: 'var(--mono)', fontSize: 11, padding: '2px 8px', borderRadius: 5, background: 'var(--card)', border: '1px solid var(--border)', color: 'var(--dim)' }}>
                {a}
              </span>
            ))}
          </div>
        )}
      </div>
    )
  }

  const verdict = verdictFor(reachable, '')
  const cfg = verdict ? (REACH_CFG[verdict] || REACH_CFG.UNKNOWN) : null
  const { file, line } = splitSite(callSite)

  return (
    <div>
      {cfg && (
        <div style={{ background: cfg.bg, border: `1px solid ${cfg.border}`, borderRadius: 12, padding: '16px 20px', marginBottom: 14, display: 'flex', alignItems: 'center', gap: 16 }}>
          <div style={{ fontSize: 30, color: cfg.color, lineHeight: 1, flexShrink: 0 }}>{cfg.icon}</div>
          <div style={{ flex: 1 }}>
            <div style={{ fontSize: 16, fontWeight: 800, color: cfg.color, marginBottom: 3 }}>{cfg.label}</div>
            <div style={{ fontSize: 12, color: 'var(--sub)', lineHeight: 1.6 }}>{cfg.desc}</div>
          </div>
          <span style={{ fontFamily: 'var(--mono)', fontSize: 10, padding: '3px 9px', borderRadius: 999, border: '1px solid var(--border)', background: 'var(--card)', color: 'var(--dim)', flexShrink: 0 }}>
            {reachable}
          </span>
        </div>
      )}

      {aliases.length > 0 && (
        <div style={{ background: 'var(--white)', border: '1px solid var(--border)', borderRadius: 12, padding: '12px 18px', marginBottom: 14 }}>
          <div style={{ fontSize: 10, fontWeight: 700, color: 'var(--dim)', textTransform: 'uppercase', letterSpacing: '.08em', marginBottom: 8 }}>Aliases</div>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
            {aliases.map((a, i) => (
              <span key={i} style={{ fontFamily: 'var(--mono)', fontSize: 11, padding: '2px 8px', borderRadius: 5, background: 'var(--card)', border: '1px solid var(--border)', color: 'var(--sub)' }}>
                {a}
              </span>
            ))}
          </div>
        </div>
      )}

      {(file || callLine) && (
        <div style={{ background: 'var(--white)', border: '1px solid var(--border)', borderRadius: 12, overflow: 'hidden' }}>
          <div style={{ padding: '12px 18px', background: 'var(--card)', borderBottom: '1px solid var(--border)', fontSize: 10, fontWeight: 700, color: 'var(--dim)', textTransform: 'uppercase', letterSpacing: '.08em' }}>
            Строка где вызывается уязвимая функция
          </div>
          {file && (
            <div style={{ padding: '12px 18px', borderBottom: callLine ? '1px solid var(--border)' : 'none', display: 'flex', alignItems: 'center', gap: 18, flexWrap: 'wrap' }}>
              <div>
                <span style={{ fontSize: 11, color: 'var(--dim)' }}>Имя файла:&nbsp;</span>
                <span style={{ fontFamily: 'var(--mono)', fontSize: 13, fontWeight: 600, color: 'var(--text)' }}>{file}</span>
              </div>
              {line && (
                <div>
                  <span style={{ fontSize: 11, color: 'var(--dim)' }}>Строка:&nbsp;</span>
                  <span style={{ fontFamily: 'var(--mono)', fontSize: 13, fontWeight: 700, color: 'var(--crit)' }}>{line}</span>
                </div>
              )}
            </div>
          )}
          {callLine && (
            <div style={{ background: '#1a2035' }}>
              <pre style={{ margin: 0, padding: '12px 18px', fontFamily: 'var(--mono)', fontSize: 12.5, lineHeight: 1.7, whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>
                {highlight(callLine)}
              </pre>
            </div>
          )}
        </div>
      )}
    </div>
  )
}
