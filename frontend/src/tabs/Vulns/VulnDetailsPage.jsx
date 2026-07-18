import { useState } from 'react'
import ReachInline from './plugins/reachability/inline'
import { buildChain } from './chain'
import { malwareHref, malwareId, malwareLabel, malwareText } from '../../lib/malware'
import { BG, COL, cveOf, ghsaOf, normalizeSeverity, prettyDate, primaryVulnId } from './utils'

const SevBadge = ({ sev }) => (
  <span style={{ fontSize: 10, fontWeight: 700, padding: '2px 8px', borderRadius: 4, background: BG[sev] || BG.UNKNOWN, color: COL[sev] || COL.UNKNOWN, whiteSpace: 'nowrap' }}>
    {sev}
  </span>
)

const LinkBtn = ({ href, children }) => (
  <a href={href} target="_blank" rel="noreferrer" className="btn btn-outline" style={{ fontSize: 11, fontWeight: 600, height: 28, padding: '0 10px', display: 'inline-flex', alignItems: 'center', gap: 4, textDecoration: 'none' }}>
    {children} ↗
  </a>
)

const Block = ({ children, style = {}, full = false }) => (
  <div style={{ background: 'var(--white)', border: '1px solid var(--border)', borderRadius: 10, padding: '14px 18px', gridColumn: full ? '1/-1' : 'auto', ...style }}>
    {children}
  </div>
)

const BlockTitle = ({ children }) => (
  <div style={{ fontSize: 10, fontWeight: 700, color: 'var(--dim)', textTransform: 'uppercase', letterSpacing: '.08em', marginBottom: 10 }}>
    {children}
  </div>
)

function ChainBlock({ pkg, project }) {
  const [expanded, setExpanded] = useState(false)
  if (!pkg || pkg.rel === 'direct') return null

  const { chain, root, rootVer, chains = [] } = buildChain(pkg.pkg, pkg.ver, project)
  if (chain.length <= 1) return null

  const renderChain = (names, idx = 0) => (
    <div style={{ display: 'flex', alignItems: 'center', flexWrap: 'wrap', gap: 4, marginBottom: idx === 0 ? 10 : 6 }}>
      {names.map((name, i) => {
        const isRoot = i === 0
        const isTarget = i === names.length - 1
        return (
          <span key={i} style={{ display: 'flex', alignItems: 'center', gap: 4 }}>
            <span style={{
              fontFamily: 'var(--mono)', fontSize: 12, fontWeight: isTarget ? 700 : isRoot ? 700 : 500,
              color: isTarget ? 'var(--crit)' : isRoot ? 'var(--safe)' : 'var(--sub)',
              background: isTarget ? 'rgba(224,40,74,.07)' : isRoot ? 'rgba(10,158,126,.07)' : 'var(--card)',
              border: `1px solid ${isTarget ? 'rgba(224,40,74,.2)' : isRoot ? 'rgba(10,158,126,.2)' : 'var(--border)'}`,
              borderRadius: 5, padding: '2px 8px',
            }}>{name}</span>
            {i < names.length - 1 && <span style={{ color: 'var(--dim)', fontSize: 12 }}>→</span>}
          </span>
        )
      })}
    </div>
  )

  const extraPaths = chains.slice(1)
  const hasAlts = extraPaths.length > 0

  return (
    <div style={{ marginTop: 16, padding: '12px 16px', background: 'rgba(10,158,126,.04)', border: '1px solid rgba(10,158,126,.2)', borderRadius: 9 }}>
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 8 }}>
        <div style={{ fontSize: 10, fontWeight: 700, textTransform: 'uppercase', letterSpacing: '.08em', color: 'var(--sub)' }}>
          Dependency chain
          {hasAlts && <span style={{ marginLeft: 6, color: 'var(--dim)', fontWeight: 600 }}>· {chains.length} path{chains.length > 1 ? 's' : ''}</span>}
        </div>
        {hasAlts && (
          <button onClick={() => setExpanded(e => !e)} style={{ border: 'none', background: 'none', cursor: 'pointer', fontSize: 11, fontWeight: 600, color: 'var(--accent)', padding: 0 }}>
            {expanded ? 'Hide alternatives' : `Show ${extraPaths.length} more`}
          </button>
        )}
      </div>

      {renderChain(chain, 0)}

      {expanded && extraPaths.length > 0 && (
        <div style={{ borderTop: '1px dashed rgba(10,158,126,.25)', paddingTop: 8, marginTop: 4 }}>
          <div style={{ fontSize: 9, fontWeight: 700, textTransform: 'uppercase', letterSpacing: '.08em', color: 'var(--dim)', marginBottom: 6 }}>Alternative paths</div>
          {extraPaths.map((c, i) => <div key={i}>{renderChain(c.chain, i + 1)}</div>)}
        </div>
      )}

      {root && root !== pkg.pkg && (
        <div style={{ display: 'flex', alignItems: 'flex-start', gap: 8, padding: '8px 12px', background: 'rgba(10,158,126,.07)', border: '1px solid rgba(10,158,126,.22)', borderRadius: 7 }}>
          <span style={{ fontSize: 13, flexShrink: 0 }}>↑</span>
          <div style={{ fontSize: 12, color: 'var(--ink)', lineHeight: 1.5 }}>
            Update <span style={{ fontFamily: 'var(--mono)', fontWeight: 700, color: 'var(--safe)' }}>{root}</span>
            {rootVer ? <span style={{ fontFamily: 'var(--mono)', color: 'var(--dim)' }}> ({rootVer})</span> : ''}
            {' '}to its latest stable version — this will pull an updated <span style={{ fontFamily: 'var(--mono)', fontWeight: 700 }}>{pkg.pkg}</span> without the vulnerability.
          </div>
        </div>
      )}
    </div>
  )
}

export default function VulnDetailsPage({ item, related, onBack, project }) {
  const [tab, setTab] = useState(0)
  if (!item) return null

  const v = item.vuln
  const cve = cveOf(v)
  const ghsa = ghsaOf(v)
  const id = primaryVulnId(v)
  const sev = normalizeSeverity(v)
  const cvss3 = v?.cvss?.cvss3
  const cvss2 = v?.cvss?.cvss2
  const cvss4 = v?.cvss?.cvss4
  const score = cvss3?.score ?? cvss4?.score ?? cvss2?.score
  const scoreLabel = cvss3 ? 'CVSS v3.1' : cvss4 ? 'CVSS v4.0' : cvss2 ? 'CVSS v2' : ''
  const shownVector = cvss3?.vector || cvss4?.vector || ''
  const shownScope = cvss3?.scope || cvss4?.scope || ''
  const ghsaLink = ghsa ? `https://github.com/advisories/${ghsa}` : (v?.refs || []).find(r => r.includes('github.com/advisories'))
  const nvdLink = cve ? `https://nvd.nist.gov/vuln/detail/${cve}` : (v?.refs || []).find(r => r.includes('nvd.nist.gov'))
  const fixRef = (v?.refs || []).find(r => /\/commit\//i.test(r))
  const fixSha = fixRef ? fixRef.split('/').pop() : null
  const malwareUrl = malwareHref(v, item.pkg)
  const malId = malwareId(v, item.pkg)
  const malwareLinkText = malwareLabel(v, item.pkg)

  return (
    <div>
      <button className="back-btn" onClick={onBack}>← Back to vulnerabilities</button>

      <div style={{ background: 'var(--white)', border: '1px solid var(--border)', borderRadius: 12, overflow: 'hidden', marginBottom: 8 }}>
        <div style={{ padding: '16px 20px', borderBottom: '1px solid var(--border)', display: 'flex', justifyContent: 'space-between', gap: 12, alignItems: 'flex-start' }}>
          <div style={{ display: 'flex', alignItems: 'flex-start', gap: 12 }}>
            <div style={{ width: 4, borderRadius: 2, flexShrink: 0, alignSelf: 'stretch', minHeight: 52, background: COL[sev] || 'var(--dim)' }} />
            <div>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap', marginBottom: 6 }}>
                <span style={{ fontSize: 20, fontWeight: 800, letterSpacing: '-.4px' }}>{id || 'Vulnerability'}</span>
                <SevBadge sev={sev} />
                {ghsa && ghsa !== id && <span style={{ fontFamily: 'var(--mono)', fontSize: 10, padding: '2px 7px', borderRadius: 4, background: 'rgba(42,106,170,.08)', color: '#60a5fa', border: '1px solid rgba(42,106,170,.2)' }}>{ghsa}</span>}
                {malId && malId !== id && malId !== ghsa && <span style={{ fontFamily: 'var(--mono)', fontSize: 10, padding: '2px 7px', borderRadius: 4, background: 'rgba(42,106,170,.08)', color: '#60a5fa', border: '1px solid rgba(42,106,170,.2)' }}>{malId}</span>}
                {v?.inKev && <span style={{ fontSize: 10, fontWeight: 700, padding: '2px 6px', borderRadius: 4, background: 'rgba(208,64,96,.15)', color: 'var(--crit)', border: '1px solid var(--crit)' }}>🔥 KEV</span>}
                {v?.isMalware && <span style={{ fontSize: 10, fontWeight: 700, padding: '2px 6px', borderRadius: 4, background: 'rgba(224,40,74,.06)', color: 'var(--sub)', border: '1px solid rgba(224,40,74,.18)' }}>☠ Malware</span>}
                {v?.isToxic && <span style={{ fontSize: 10, fontWeight: 700, padding: '2px 6px', borderRadius: 4, background: 'rgba(208,64,96,.06)', color: 'var(--crit)', border: '1px solid rgba(208,64,96,.25)' }}>☣ Toxic</span>}
                {v?.pocs?.length > 0 && <span style={{ fontSize: 10, fontWeight: 700, padding: '2px 6px', borderRadius: 4, background: 'rgba(200,112,48,.12)', color: 'var(--high)', border: '1px solid var(--high)' }}>💥 PoC</span>}
              </div>
              <div style={{ fontSize: 13, color: 'var(--sub)' }}>{v?.summary || 'No summary'}</div>
              <div style={{ marginTop: 4, fontFamily: 'var(--mono)', fontSize: 11, color: 'var(--accent)' }}>{item.pkg.pkg}{item.pkg.ver ? `@${item.pkg.ver}` : ''}</div>
            </div>
          </div>
          <div style={{ display: 'flex', gap: 6, flexShrink: 0, flexWrap: 'wrap' }}>
            {nvdLink && <LinkBtn href={nvdLink}>NVD</LinkBtn>}
            {ghsaLink && <LinkBtn href={ghsaLink}>GitHub Advisory</LinkBtn>}
          </div>
        </div>

        <div className="dtabs" style={{ marginBottom: 0 }}>
          <button className={`dtab${tab === 0 ? ' on' : ''}`} onClick={() => setTab(0)}>Overview</button>
          <button className={`dtab${tab === 1 ? ' on' : ''}`} onClick={() => setTab(1)}>Reachability</button>
        </div>
      </div>

      {tab === 0 && (
        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 12 }}>
          <Block>
            <BlockTitle>CVSS / EPSS</BlockTitle>
            <div style={{ display: 'flex', alignItems: 'baseline', gap: 8, marginBottom: 4, flexWrap: 'wrap' }}>
              <span style={{ fontFamily: 'var(--mono)', fontSize: 26, fontWeight: 700, lineHeight: 1, color: COL[sev] || 'var(--dim)' }}>{typeof score === 'number' ? score.toFixed(1) : '—'}</span>
              <SevBadge sev={sev} />
              <span style={{ fontSize: 10, color: 'var(--dim)', fontFamily: 'var(--mono)' }}>{scoreLabel}</span>
              {shownScope && <span style={{ fontSize: 10, fontFamily: 'var(--mono)', fontWeight: 700, padding: '2px 6px', borderRadius: 3, border: '1px solid var(--border)', color: shownScope === 'Changed' ? 'var(--crit)' : 'var(--dim)', background: shownScope === 'Changed' ? 'rgba(220,38,38,.08)' : 'transparent', textTransform: 'uppercase', letterSpacing: '.04em' }}>Scope: {shownScope}</span>}
            </div>
            {shownVector && <div style={{ fontFamily: 'var(--mono)', fontSize: 10, color: 'var(--dim)', marginBottom: 8, wordBreak: 'break-all' }}>{shownVector}</div>}
            {cvss3 && cvss4 && <div style={{ fontFamily: 'var(--mono)', fontSize: 10, color: 'var(--dim)', marginBottom: 8, wordBreak: 'break-all', opacity: .7 }}><span style={{ marginRight: 6 }}>CVSS v4.0 · {cvss4.score.toFixed(1)}{cvss4.scope ? ` · Scope: ${cvss4.scope}` : ''}</span>{cvss4.vector}</div>}
            {v?.epss && <><div style={{ height: 1, background: 'var(--border)', margin: '8px 0' }} /><div style={{ fontSize: 10, fontWeight: 700, color: 'var(--dim)', textTransform: 'uppercase', letterSpacing: '.06em', marginBottom: 5 }}>EPSS</div><div style={{ display: 'flex', alignItems: 'center', gap: 8 }}><span style={{ fontFamily: 'var(--mono)', fontSize: 12, fontWeight: 700, minWidth: 48, color: 'var(--dim)' }}>{(v.epss.epss * 100).toFixed(2)}%</span><div style={{ flex: 1, maxWidth: 120, height: 4, background: 'var(--border)', borderRadius: 2, overflow: 'hidden' }}><div style={{ width: `${Math.min(100, v.epss.epss * 100)}%`, height: '100%', background: 'var(--dim)', borderRadius: 2 }} /></div><span style={{ fontSize: 10, color: 'var(--sub)' }}>{Math.round(v.epss.percentile * 100)}th pct.</span></div></>}
          </Block>

          <Block>
            <BlockTitle>Remediation</BlockTitle>
            {v?.fix ? (<><div style={{ marginBottom: 8 }}><span style={{ fontSize: 11, color: 'var(--sub)' }}>Update to</span>{' '}<span style={{ background: 'rgba(26,138,90,.1)', color: 'var(--safe)', border: '1px solid rgba(26,138,90,.25)', fontSize: 10, fontWeight: 700, padding: '2px 8px', borderRadius: 4, fontFamily: 'var(--mono)' }}>→ {v.fix}</span></div><div style={{ fontSize: 12, color: 'var(--sub)', lineHeight: 1.6 }}>Upgrade <span style={{ fontFamily: 'var(--mono)', fontWeight: 600 }}>{item.pkg.pkg}</span> from <span style={{ fontFamily: 'var(--mono)' }}>{item.pkg.ver}</span> to <span style={{ fontFamily: 'var(--mono)', fontWeight: 700 }}>{v.fix}</span> or later.</div></>) : v?.isToxic ? (<div style={{ fontSize: 12, color: 'var(--sub)' }}>Not applicable — no patch exists for a toxic repository match. Consider removing or replacing this package.</div>) : (<div style={{ color: 'var(--crit)', fontSize: 12, fontWeight: 600 }}>⚠ No fix available</div>)}
            {fixRef && <><div style={{ height: 1, background: 'var(--border)', margin: '10px 0' }} /><div style={{ fontSize: 9, fontWeight: 700, color: 'var(--dim)', textTransform: 'uppercase', letterSpacing: '.06em', marginBottom: 5 }}>Fix commit</div><a href={fixRef} target="_blank" rel="noreferrer" style={{ color: 'var(--accent)', fontFamily: 'var(--mono)', fontSize: 11, wordBreak: 'break-all' }}>{fixSha} ↗</a></>}
            {v?.published && <><div style={{ height: 1, background: 'var(--border)', margin: '10px 0' }} /><div style={{ fontSize: 9, fontWeight: 700, color: 'var(--dim)', textTransform: 'uppercase', letterSpacing: '.06em', marginBottom: 4 }}>Published</div><div style={{ fontSize: 12, color: 'var(--sub)' }}>{prettyDate(v.published)}</div></>}
          </Block>

          <Block full>
            <BlockTitle>Description</BlockTitle>
            <div style={{ fontSize: 13, lineHeight: 1.7, color: 'var(--text)', whiteSpace: 'pre-wrap' }}>{v?.details || v?.summary || 'No description.'}</div>
            {v?.isMalware && (
              <div style={{ marginTop: 10, padding: '10px 12px', borderRadius: 8, background: 'rgba(224,40,74,.06)', border: '1px solid rgba(224,40,74,.22)' }}>
                <div style={{ fontSize: 11, fontWeight: 700, color: 'var(--crit)', marginBottom: 4 }}>Malware classification</div>
                <div style={{ fontSize: 12, color: 'var(--sub)', lineHeight: 1.6 }}>{malwareText(v)}</div>
                {malwareUrl && <a href={malwareUrl} target="_blank" rel="noreferrer" style={{ display: 'inline-block', marginTop: 6, fontFamily: 'var(--mono)', fontSize: 11, color: 'var(--accent)' }}>{malwareLinkText} ↗</a>}
              </div>
            )}
            {v?.cvss?.description && v.cvss.description !== v.details && <div style={{ marginTop: 10, fontSize: 12, color: 'var(--sub)', lineHeight: 1.7 }}><b style={{ color: 'var(--text)' }}>NVD context:</b> {v.cvss.description}</div>}
            {(ghsa || cve || malId) && <div style={{ marginTop: 10, display: 'flex', gap: 8, flexWrap: 'wrap' }}>{ghsa && <span style={{ fontFamily: 'var(--mono)', fontSize: 11, padding: '2px 8px', borderRadius: 5, background: 'var(--card)', border: '1px solid var(--border)' }}>GHSA: {ghsa}</span>}{malId && <span style={{ fontFamily: 'var(--mono)', fontSize: 11, padding: '2px 8px', borderRadius: 5, background: 'var(--bg)', color: 'var(--dim)', border: '1px solid var(--border)' }}>MAL: {malId}</span>}{cve && cve !== ghsa && <span style={{ fontFamily: 'var(--mono)', fontSize: 11, padding: '2px 8px', borderRadius: 5, background: 'var(--card)', border: '1px solid var(--border)' }}>CVE: {cve}</span>}</div>}
          </Block>

          <Block>
            <BlockTitle>Public exploits (PoC)</BlockTitle>
            {v?.pocs?.length ? <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>{v.pocs.map((poc, i) => <a key={i} href={poc.url} target="_blank" rel="noreferrer" style={{ display: 'inline-flex', alignItems: 'center', gap: 6, background: 'rgba(200,112,48,.1)', border: '1px solid rgba(200,112,48,.3)', color: '#c87030', padding: '6px 12px', borderRadius: 7, fontSize: 12, fontWeight: 600, textDecoration: 'none' }}>💥 {poc.name} &nbsp;⭐ {poc.stars}</a>)}</div> : <div style={{ display: 'flex', alignItems: 'center', gap: 8, background: 'var(--card)', border: '1px solid var(--border)', borderRadius: 8, padding: '10px 14px' }}><span>✓</span><div style={{ fontSize: 12, fontWeight: 700, color: 'var(--sub)' }}>No public PoC found</div></div>}
          </Block>

          <Block>
            <BlockTitle>CISA KEV</BlockTitle>
            {v?.inKev ? <div style={{ display: 'inline-flex', alignItems: 'center', gap: 8, background: 'rgba(208,64,96,.08)', border: '1px solid rgba(208,64,96,.25)', borderRadius: 8, padding: '10px 14px' }}><span>🔥</span><div><div style={{ fontSize: 12, fontWeight: 700, color: 'var(--crit)' }}>In CISA KEV catalog</div><div style={{ fontSize: 11, color: 'var(--sub)', marginTop: 2 }}>Actively exploited in the wild</div></div></div> : <div style={{ display: 'inline-flex', alignItems: 'center', gap: 8, background: 'var(--card)', border: '1px solid var(--border)', borderRadius: 8, padding: '10px 14px' }}><span>✓</span><div><div style={{ fontSize: 12, fontWeight: 700, color: 'var(--sub)' }}>Not in CISA KEV catalog</div><div style={{ fontSize: 11, color: 'var(--dim)', marginTop: 2 }}>No known active exploitation</div></div></div>}
          </Block>

          <ChainBlock pkg={item?.pkg} project={project} />

          {item?.pkg?.toxic?.found && <Block full style={{ border: '1px solid rgba(208,64,96,.3)', background: 'rgba(208,64,96,.03)' }}><BlockTitle>☠ Toxic repository match</BlockTitle><div style={{ fontSize: 13, lineHeight: 1.7, color: 'var(--text)' }}><div><b>Problem type:</b> {item.pkg.toxic.problemType || '—'}</div><div><b>Description:</b> {item.pkg.toxic.description || '—'}</div></div></Block>}

          {(v?.refs || []).length > 0 && <Block full><BlockTitle>References</BlockTitle>{v.refs.map((ref, i) => <a key={`${ref}-${i}`} href={ref} target="_blank" rel="noreferrer" style={{ display: 'block', color: 'var(--accent)', fontSize: 12, marginBottom: 6, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', maxWidth: '100%' }}>{ref} ↗</a>)}</Block>}

          <Block full>
            {(() => {
              const allAffected = [{ project: project?.name || 'current', pkg: item.pkg.pkg, ver: item.pkg.ver, sev, isCurrent: true }, ...related]
              return (
                <>
                  <BlockTitle>Affected in {allAffected.length} project{allAffected.length !== 1 ? 's' : ''}</BlockTitle>
                  <div style={{ border: '1px solid var(--border)', borderRadius: 8, overflow: 'hidden' }}>
                    <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 8, padding: '8px 10px', background: 'var(--card)', fontSize: 10, fontWeight: 700, color: 'var(--dim)', textTransform: 'uppercase', letterSpacing: '.08em' }}><span>Project</span><span>Library</span></div>
                    {allAffected.map((r, i) => <div key={i} style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 8, padding: '10px', borderTop: i > 0 ? '1px solid var(--border)' : 'none', fontSize: 12, alignItems: 'center' }}><span style={{ color: 'var(--accent)', fontWeight: r.isCurrent ? 700 : 400 }}>{r.project}{r.isCurrent && <span style={{ fontSize: 9, background: 'rgba(42,106,170,.1)', color: 'var(--low)', padding: '1px 6px', borderRadius: 4, marginLeft: 6 }}>current</span>}</span><span style={{ fontFamily: 'var(--mono)' }}>{r.pkg}{r.ver ? `@${r.ver}` : ''}</span></div>)}
                  </div>
                </>
              )
            })()}
          </Block>
        </div>
      )}

      {tab === 1 && <div style={{ marginTop: 8 }}><ReachInline vuln={v} pkg={item.pkg} project={project} /></div>}
    </div>
  )
}
