import { buildChain } from './chain'
import { highlight, splitSite } from './plugins/reachability/ui.jsx'

export default function PkgInfo({ pkg, project }) {
  if (!pkg) return null

  const packageUsage = pkg.packageUsage || ''
  const importSite = pkg.importSite || ''
  const importLine = pkg.importLine || ''
  const introducedBy = pkg.introducedBy || ''
  const occurrences = Array.isArray(pkg.occurrences) ? pkg.occurrences : []

  const { chain = [], chains = [] } = buildChain(pkg.pkg, pkg.ver, project) || {}
  const extraCount = Math.max(0, chains.length - 1)

  const cell = (label, value) => value ? (
    <div>
      <div style={{ fontSize: 9, fontWeight: 700, color: 'var(--dim)', textTransform: 'uppercase', letterSpacing: '.07em', marginBottom: 3 }}>{label}</div>
      <div style={{ fontFamily: 'var(--mono)', fontSize: 12, color: 'var(--text)', wordBreak: 'break-all' }}>{value}</div>
    </div>
  ) : null

  const usageLower = packageUsage.toLowerCase()
  const showUsage = usageLower === 'used' || usageLower === 'used-transitive'
  const isTransitive = usageLower === 'used-transitive'

  return (
    <div style={{ padding: '14px 16px', background: 'var(--card)', borderBottom: '1px solid var(--border)', display: 'flex', flexDirection: 'column', gap: 12 }}>

      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit,minmax(150px,1fr))', gap: 12 }}>
        {cell('Package', `${pkg.pkg}${pkg.ver ? '@' + pkg.ver : ''}`)}
        {cell('Relation', pkg.rel || '—')}
        {cell('System', pkg.system || pkg.sys || '')}
        {cell('PURL', pkg.purl)}
      </div>

      <div>
        <div style={{ fontSize: 9, fontWeight: 700, color: 'var(--dim)', textTransform: 'uppercase', letterSpacing: '.07em', marginBottom: 5 }}>Dependency path</div>
        {chain.length > 1 ? (
          <div style={{ display: 'inline-flex', alignItems: 'center', gap: 4, flexWrap: 'wrap', padding: '6px 10px', borderRadius: 6, background: 'var(--white)', border: '1px solid var(--border)' }}>
            {chain.map((name, i) => (
              <span key={i} style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                <span style={{ fontFamily: 'var(--mono)', fontSize: 11, fontWeight: 700, color: i === 0 ? 'var(--safe)' : i === chain.length - 1 ? 'var(--crit)' : 'var(--sub)' }}>{name}</span>
                {i < chain.length - 1 && <span style={{ color: 'var(--dim)', fontSize: 10 }}>→</span>}
              </span>
            ))}
            {extraCount > 0 && <span style={{ marginLeft: 4, fontSize: 9, fontWeight: 700, color: 'var(--accent)', background: 'rgba(26,95,255,.1)', padding: '1px 5px', borderRadius: 3 }}>+{extraCount} alt</span>}
          </div>
        ) : (
          <div style={{ fontSize: 12, color: 'var(--sub)' }}>
            {introducedBy
              ? <>Притянут через <span style={{ fontFamily: 'var(--mono)', fontWeight: 600, color: 'var(--text)' }}>{introducedBy}</span></>
              : <span style={{ color: 'var(--dim)' }}>{(pkg.rel || 'transitive') === 'direct' ? 'Direct dependency.' : 'Transitive dependency — full path is not in this scan (restored / no dependency graph). Re-upload the SBOM to see the chain.'}</span>}
          </div>
        )}
      </div>

      {showUsage && (
        <div style={{
          background: isTransitive ? 'rgba(168,128,32,.03)' : 'rgba(168,128,32,.08)',
          border: `1px solid ${isTransitive ? 'rgba(168,128,32,.13)' : 'rgba(168,128,32,.28)'}`,
          borderRadius: 10,
          padding: '10px 14px',
        }}>
          <span style={{ fontSize: 12, fontWeight: 800, color: isTransitive ? 'rgba(200,140,40,.5)' : '#c87030', letterSpacing: '.02em' }}>
            ● {isTransitive ? 'Used (transitive)' : 'Used'}
          </span>
        </div>
      )}

      {(() => {
        const { file, line } = splitSite(importSite)
        if (!file && !importLine) return null
        return (
          <div style={{ background: 'var(--white)', border: '1px solid var(--border)', borderRadius: 10, overflow: 'hidden' }}>
            <div style={{ padding: '10px 14px', background: 'var(--card)', borderBottom: '1px solid var(--border)', fontSize: 9, fontWeight: 700, color: 'var(--dim)', textTransform: 'uppercase', letterSpacing: '.08em' }}>
              Где импортируется
            </div>
            {file && (
              <div style={{ padding: '10px 14px', borderBottom: importLine ? '1px solid var(--border)' : 'none', display: 'flex', gap: 18, flexWrap: 'wrap' }}>
                <div><span style={{ fontSize: 11, color: 'var(--dim)' }}>Имя файла:&nbsp;</span><span style={{ fontFamily: 'var(--mono)', fontSize: 12.5, fontWeight: 600 }}>{file}</span></div>
                {line && <div><span style={{ fontSize: 11, color: 'var(--dim)' }}>Строка:&nbsp;</span><span style={{ fontFamily: 'var(--mono)', fontSize: 12.5, fontWeight: 700, color: 'var(--crit)' }}>{line}</span></div>}
              </div>
            )}
            {importLine && (
              <div style={{ background: '#1a2035' }}>
                <pre style={{ margin: 0, padding: '10px 14px', fontFamily: 'var(--mono)', fontSize: 12, lineHeight: 1.7, whiteSpace: 'pre-wrap', wordBreak: 'break-word' }}>
                  {highlight(importLine)}
                </pre>
              </div>
            )}
          </div>
        )
      })()}

      {(occurrences.length > 0 || introducedBy) && (
        <div style={{ background: 'var(--white)', border: '1px solid var(--border)', borderRadius: 10, overflow: 'hidden' }}>
          <div style={{ padding: '10px 14px', background: 'var(--card)', borderBottom: '1px solid var(--border)', display: 'flex', alignItems: 'center', gap: 8 }}>
            <span style={{ fontSize: 9, fontWeight: 700, color: 'var(--dim)', textTransform: 'uppercase', letterSpacing: '.08em' }}>Где используется</span>
            {occurrences.length > 0 && <span style={{ fontFamily: 'var(--mono)', fontSize: 10, fontWeight: 700, padding: '2px 8px', borderRadius: 10, background: 'rgba(42,106,170,.1)', color: 'var(--low)' }}>{occurrences.length} файл{occurrences.length === 1 ? '' : occurrences.length < 5 ? 'а' : 'ов'}</span>}
          </div>
          {introducedBy && (
            <div style={{ padding: '10px 14px', borderBottom: occurrences.length > 0 ? '1px solid var(--border)' : 'none' }}>
              <span style={{ fontSize: 11, color: 'var(--dim)' }}>Притянут через:&nbsp;</span>
              <span style={{ fontFamily: 'var(--mono)', fontSize: 12, fontWeight: 600 }}>{introducedBy}</span>
            </div>
          )}
          {occurrences.length > 0 && (
            <div style={{ maxHeight: 240, overflowY: 'auto' }}>
              {occurrences.map((f, i) => (
                <div key={i} style={{ padding: '7px 14px', borderBottom: i < occurrences.length - 1 ? '1px solid var(--border)' : 'none', fontFamily: 'var(--mono)', fontSize: 11.5, color: 'var(--sub)', display: 'flex', gap: 8 }}>
                  <span style={{ color: 'var(--dim)', fontSize: 10, minWidth: 22, textAlign: 'right' }}>{i + 1}</span>
                  <span style={{ overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{f}</span>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  )
}
