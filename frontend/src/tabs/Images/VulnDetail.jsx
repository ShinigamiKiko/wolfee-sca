import { useEffect, useMemo, useState } from 'react'
import { fetchCveDetail } from '../../lib/api'
import { BG, COL, prettyDate } from '../Vulns/utils'


const isCveId  = (s) => /^CVE-\d{4}-\d+/i.test(s || '')
const isGhsaId = (s) => /^GHSA-/i.test(s || '')

const normalizePocs = (...sources) => {
  const seen = new Set()
  const out  = []
  for (const src of sources) {
    if (!Array.isArray(src)) continue
    for (const item of src) {
      if (!item) continue
      const url = (typeof item === 'string' ? item : item.url || item.URL || '').trim()
      if (!url || url === '#' || seen.has(url)) continue
      seen.add(url)
      const name  = (typeof item === 'string' ? '' : item.name || item.Name || '').trim() || url
      const stars = typeof item === 'object' ? (item.stars ?? item.Stars ?? 0) : 0
      out.push({ url, name, stars })
    }
  }
  return out
}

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

export default function VulnDetail({ vuln, image, scanner, onBack, triageEntry, onTriage, onUntriage }) {
  const [enriched, setEnriched] = useState(null)
  const [loading,  setLoading]  = useState(false)
  const [err,      setErr]      = useState(null)

  const lookupId = vuln.id || vuln.cve || ''
  const headerId = vuln.cve || vuln.id || '—'

  useEffect(() => {
    if (!lookupId) return
    setEnriched(null); setErr(null); setLoading(true)
    const ctrl = new AbortController()
    fetchCveDetail(lookupId, ctrl.signal)
      .then(d => { setEnriched(d); setLoading(false) })
      .catch(e => {
        if (e.name === 'AbortError') return
        setErr(e.message || 'lookup failed')
        setLoading(false)
      })
    return () => ctrl.abort()
  }, [lookupId])

  const sev         = (vuln.severity || 'UNKNOWN').toString().toUpperCase()
  const cvss3       = enriched?.cvss?.cvss3
  const cvss2       = enriched?.cvss?.cvss2
  const score       = vuln.cvss ?? cvss3?.score ?? cvss2?.score ?? null
  const parserVector = vuln.cvssVector || ''
  const labelFromVector = parserVector.startsWith('CVSS:4') ? 'CVSS v4.0'
                        : parserVector.startsWith('CVSS:3') ? 'CVSS v3.1'
                        : parserVector.startsWith('CVSS:2') ? 'CVSS v2'
                        : ''
  const scoreLabel  = cvss3 ? 'CVSS v3.1' : cvss2 ? 'CVSS v2' : labelFromVector
  const shownVector = cvss3?.vector || cvss2?.vector || parserVector || ''
  const shownScope  = cvss3?.scope  || ''
  const description = vuln.summary || enriched?.cvss?.description || ''
  const epssScore   = vuln.epss          ?? enriched?.epss?.epss       ?? null
  const epssPct     = vuln.epssPercentile?? enriched?.epss?.percentile ?? null
  const inKev       = vuln.inKev || !!enriched?.inKev
  const parserPocs  = Array.isArray(vuln?.pocs)     ? vuln.pocs
                    : Array.isArray(vuln?.PoCs)     ? vuln.PoCs
                    : Array.isArray(vuln?.pocUrls)  ? vuln.pocUrls
                    : Array.isArray(vuln?.PoCURLs)  ? vuln.PoCURLs
                    : []
  const pocs        = normalizePocs(enriched?.pocs, parserPocs)
  const aliases     = enriched?.aliases || []
  const sources     = enriched?.sources || {}

  const refs = useMemo(() => {
    const seen = new Set()
    const out  = []
    const push = (u) => { if (u && !seen.has(u)) { seen.add(u); out.push(u) } }
    push(vuln.reference)
    for (const r of (enriched?.refs || [])) push(r)
    return out
  }, [vuln.reference, enriched])

  const ghsa     = aliases.find(a => isGhsaId(a)) || (isGhsaId(headerId) ? headerId : '')
  const cve      = isCveId(headerId) ? headerId : (aliases.find(a => isCveId(a)) || vuln.cve || '')
  const ghsaLink = ghsa ? `https://github.com/advisories/${ghsa}` : null
  const nvdLink  = cve ? `https://nvd.nist.gov/vuln/detail/${cve}` : null
  const fixRef   = refs.find(r => /\/commit\//i.test(r))
  const fixSha   = fixRef ? fixRef.split('/').pop() : null
  const hasFix   = Array.isArray(vuln.fixed) && vuln.fixed.length > 0

  const sourceTags = []
  if (sources.NVD) sourceTags.push('NVD')
  if (sources.OSV) sourceTags.push('OSV')
  if (epssScore != null && enriched?.epss) sourceTags.push('EPSS')
  if (inKev) sourceTags.push('KEV')
  if (pocs.length) sourceTags.push(`PoC×${pocs.length}`)

  return (
    <div>
      <button className="back-btn" onClick={onBack}>← All vulnerabilities</button>

      <div style={{ background: 'var(--white)', border: '1px solid var(--border)', borderRadius: 12, overflow: 'hidden', marginBottom: 8 }}>
        <div style={{ padding: '16px 20px', borderBottom: '1px solid var(--border)', display: 'flex', justifyContent: 'space-between', gap: 12, alignItems: 'flex-start', flexWrap: 'wrap' }}>
          <div style={{ display: 'flex', alignItems: 'flex-start', gap: 12, flex: 1, minWidth: 0 }}>
            <div style={{ width: 4, borderRadius: 2, flexShrink: 0, alignSelf: 'stretch', minHeight: 52, background: COL[sev] || 'var(--dim)' }} />
            <div style={{ minWidth: 0 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap', marginBottom: 6 }}>
                <span style={{ fontSize: 20, fontWeight: 800, letterSpacing: '-.4px', fontFamily: 'var(--mono)' }}>{headerId}</span>
                <SevBadge sev={sev} />
                {ghsa && ghsa !== headerId && <span style={{ fontFamily: 'var(--mono)', fontSize: 10, padding: '2px 7px', borderRadius: 4, background: 'rgba(42,106,170,.08)', color: '#60a5fa', border: '1px solid rgba(42,106,170,.2)' }}>{ghsa}</span>}
                {inKev && <span style={{ fontSize: 10, fontWeight: 700, padding: '2px 6px', borderRadius: 4, background: 'rgba(208,64,96,.15)', color: 'var(--crit)', border: '1px solid var(--crit)' }}>🔥 KEV</span>}
                {pocs.length > 0 && <span style={{ fontSize: 10, fontWeight: 700, padding: '2px 6px', borderRadius: 4, background: 'rgba(200,112,48,.12)', color: 'var(--high)', border: '1px solid var(--high)' }}>💥 PoC</span>}
                {triageEntry?.action === 'fp' && <span className="chip chip-fp" style={{ fontSize: 10, padding: '2px 7px' }}>False positive</span>}
                {triageEntry?.action === 'ignore' && <span className="chip chip-ign" style={{ fontSize: 10, padding: '2px 7px' }}>Ignored{triageEntry.expires ? ` · ${triageEntry.expires}` : ''}</span>}
              </div>
              <div style={{ fontSize: 13, color: 'var(--sub)' }}>{vuln.summary || 'No summary'}</div>
              {(vuln.pkgName || vuln.pkgVersion) && (
                <div style={{ marginTop: 4, fontFamily: 'var(--mono)', fontSize: 11, color: 'var(--accent)' }}>
                  {vuln.pkgName}{vuln.pkgVersion ? `@${vuln.pkgVersion}` : ''}
                </div>
              )}
              {image && (
                <div style={{ fontSize: 11, color: 'var(--dim)', marginTop: 2 }}>
                  in <span style={{ fontFamily: 'var(--mono)' }}>{image}</span>{scanner ? ` · ${scanner}` : ''}
                </div>
              )}
            </div>
          </div>
          <div style={{ display: 'flex', gap: 6, flexShrink: 0, flexWrap: 'wrap', alignItems: 'center' }}>
            {nvdLink && <LinkBtn href={nvdLink}>NVD</LinkBtn>}
            {ghsaLink && <LinkBtn href={ghsaLink}>GitHub Advisory</LinkBtn>}
            {onTriage && !triageEntry && (
              <button className="btn btn-outline" style={{ fontSize: 11, fontWeight: 600, height: 28, padding: '0 10px' }} onClick={() => onTriage(vuln)}>
                Triage…
              </button>
            )}
            {onUntriage && triageEntry && (
              <button className="btn btn-outline" style={{ fontSize: 11, fontWeight: 600, height: 28, padding: '0 10px' }} onClick={() => onUntriage(vuln)}>
                Remove triage
              </button>
            )}
          </div>
        </div>
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 12 }}>
        <Block>
          <BlockTitle>CVSS / EPSS</BlockTitle>
          <div style={{ display: 'flex', alignItems: 'baseline', gap: 8, marginBottom: 4, flexWrap: 'wrap' }}>
            <span style={{ fontFamily: 'var(--mono)', fontSize: 26, fontWeight: 700, lineHeight: 1, color: COL[sev] || 'var(--dim)' }}>
              {typeof score === 'number' ? score.toFixed(1) : '—'}
            </span>
            <SevBadge sev={sev} />
            {scoreLabel && <span style={{ fontSize: 10, color: 'var(--dim)', fontFamily: 'var(--mono)' }}>{scoreLabel}</span>}
            {shownScope && <span style={{ fontSize: 10, fontFamily: 'var(--mono)', fontWeight: 700, padding: '2px 6px', borderRadius: 3, border: '1px solid var(--border)', color: shownScope === 'Changed' ? 'var(--crit)' : 'var(--dim)', background: shownScope === 'Changed' ? 'rgba(220,38,38,.08)' : 'transparent', textTransform: 'uppercase', letterSpacing: '.04em' }}>Scope: {shownScope}</span>}
          </div>
          {shownVector && <div style={{ fontFamily: 'var(--mono)', fontSize: 10, color: 'var(--dim)', marginBottom: 8, wordBreak: 'break-all' }}>{shownVector}</div>}
          {epssScore != null && (
            <>
              <div style={{ height: 1, background: 'var(--border)', margin: '8px 0' }} />
              <div style={{ fontSize: 10, fontWeight: 700, color: 'var(--dim)', textTransform: 'uppercase', letterSpacing: '.06em', marginBottom: 5 }}>EPSS</div>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <span style={{ fontFamily: 'var(--mono)', fontSize: 12, fontWeight: 700, minWidth: 56, color: 'var(--dim)' }}>{(epssScore * 100).toFixed(2)}%</span>
                <div style={{ flex: 1, maxWidth: 120, height: 4, background: 'var(--border)', borderRadius: 2, overflow: 'hidden' }}>
                  <div style={{ width: `${Math.min(100, epssScore * 100)}%`, height: '100%', background: 'var(--dim)', borderRadius: 2 }} />
                </div>
                {epssPct != null && <span style={{ fontSize: 10, color: 'var(--sub)' }}>{Math.round(epssPct * 100)}th pct.</span>}
              </div>
            </>
          )}
        </Block>

        <Block>
          <BlockTitle>Remediation</BlockTitle>
          {hasFix ? (
            <>
              <div style={{ marginBottom: 8 }}>
                <span style={{ fontSize: 11, color: 'var(--sub)' }}>Update to</span>{' '}
                <span style={{ background: 'rgba(26,138,90,.1)', color: 'var(--safe)', border: '1px solid rgba(26,138,90,.25)', fontSize: 10, fontWeight: 700, padding: '2px 8px', borderRadius: 4, fontFamily: 'var(--mono)' }}>→ {vuln.fixed.join(', ')}</span>
              </div>
              {(vuln.pkgName || vuln.pkgVersion) && (
                <div style={{ fontSize: 12, color: 'var(--sub)', lineHeight: 1.6 }}>
                  Upgrade <span style={{ fontFamily: 'var(--mono)', fontWeight: 600 }}>{vuln.pkgName}</span>
                  {vuln.pkgVersion ? <> from <span style={{ fontFamily: 'var(--mono)' }}>{vuln.pkgVersion}</span></> : null}
                  {' '}to <span style={{ fontFamily: 'var(--mono)', fontWeight: 700 }}>{vuln.fixed.join(', ')}</span> or later.
                </div>
              )}
            </>
          ) : (
            <div style={{ color: 'var(--crit)', fontSize: 12, fontWeight: 600 }}>⚠ No fix available</div>
          )}
          {fixRef && (
            <>
              <div style={{ height: 1, background: 'var(--border)', margin: '10px 0' }} />
              <div style={{ fontSize: 9, fontWeight: 700, color: 'var(--dim)', textTransform: 'uppercase', letterSpacing: '.06em', marginBottom: 5 }}>Fix commit</div>
              <a href={fixRef} target="_blank" rel="noreferrer" style={{ color: 'var(--accent)', fontFamily: 'var(--mono)', fontSize: 11, wordBreak: 'break-all' }}>{fixSha} ↗</a>
            </>
          )}
          {enriched?.published && (
            <>
              <div style={{ height: 1, background: 'var(--border)', margin: '10px 0' }} />
              <div style={{ fontSize: 9, fontWeight: 700, color: 'var(--dim)', textTransform: 'uppercase', letterSpacing: '.06em', marginBottom: 4 }}>Published</div>
              <div style={{ fontSize: 12, color: 'var(--sub)' }}>{prettyDate(enriched.published)}</div>
            </>
          )}
        </Block>

        {(vuln.layerDigest || vuln.layerCreatedBy) && (
          <Block full>
            <BlockTitle>Layer info</BlockTitle>
            {vuln.layerDigest && (
              <div style={{ marginBottom: vuln.layerCreatedBy ? 10 : 0 }}>
                <div style={{ fontSize: 9, fontWeight: 700, color: 'var(--dim)', textTransform: 'uppercase', letterSpacing: '.06em', marginBottom: 4 }}>Digest</div>
                <span style={{ fontFamily: 'var(--mono)', fontSize: 11, color: 'var(--sub)', wordBreak: 'break-all' }}>{vuln.layerDigest}</span>
              </div>
            )}
            {vuln.layerCreatedBy && (
              <div>
                <div style={{ fontSize: 9, fontWeight: 700, color: 'var(--high)', textTransform: 'uppercase', letterSpacing: '.06em', marginBottom: 4 }}>Vulnerable instruction</div>
                <pre style={{
                  margin: 0, fontFamily: 'var(--mono)', fontSize: 11,
                  color: 'var(--text)', background: 'rgba(200,112,48,.06)',
                  border: '1px solid rgba(200,112,48,.2)', borderRadius: 7,
                  padding: '8px 12px', whiteSpace: 'pre-wrap', wordBreak: 'break-all',
                  lineHeight: 1.6,
                }}>{vuln.layerCreatedBy}</pre>
              </div>
            )}
          </Block>
        )}

        <Block full>
          <BlockTitle>Description{sources.NVD ? ' · NVD' : sources.OSV && enriched?.cvss?.description ? ' · OSV' : ''}</BlockTitle>
          {description
            ? <div style={{ fontSize: 13, lineHeight: 1.7, color: 'var(--text)', whiteSpace: 'pre-wrap' }}>{description}</div>
            : <div style={{ fontSize: 12, color: 'var(--dim)', fontStyle: 'italic' }}>No description available</div>}
          {(ghsa || cve) && (
            <div style={{ marginTop: 10, display: 'flex', gap: 8, flexWrap: 'wrap' }}>
              {ghsa && <span style={{ fontFamily: 'var(--mono)', fontSize: 11, padding: '2px 8px', borderRadius: 5, background: 'var(--card)', border: '1px solid var(--border)' }}>GHSA: {ghsa}</span>}
              {cve && cve !== ghsa && <span style={{ fontFamily: 'var(--mono)', fontSize: 11, padding: '2px 8px', borderRadius: 5, background: 'var(--card)', border: '1px solid var(--border)' }}>CVE: {cve}</span>}
            </div>
          )}
          {aliases.length > 0 && (
            <div style={{ marginTop: 10, display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
              <span style={{ fontSize: 9, fontWeight: 700, textTransform: 'uppercase', letterSpacing: '.08em', color: 'var(--dim)' }}>Also known as</span>
              {aliases.filter(a => a !== ghsa && a !== cve).map((a, i) => (
                <span key={i} style={{ fontFamily: 'var(--mono)', fontSize: 11, padding: '2px 7px', borderRadius: 5, background: 'var(--bg)', color: 'var(--sub)', border: '1px solid var(--border)' }}>{a}</span>
              ))}
            </div>
          )}
        </Block>

        <Block>
          <BlockTitle>Public exploits (PoC)</BlockTitle>
          {pocs.length ? (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
              {pocs.slice(0, 25).map((p, i) => (
                <a key={i} href={p.url} target="_blank" rel="noreferrer" style={{ display: 'inline-flex', alignItems: 'center', gap: 6, background: 'rgba(200,112,48,.1)', border: '1px solid rgba(200,112,48,.3)', color: '#c87030', padding: '6px 12px', borderRadius: 7, fontSize: 12, fontWeight: 600, textDecoration: 'none' }}>
                  💥 {p.name || p.url} {typeof p.stars === 'number' && p.stars > 0 ? <>&nbsp;⭐ {p.stars}</> : null}
                </a>
              ))}
            </div>
          ) : (
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, background: 'var(--card)', border: '1px solid var(--border)', borderRadius: 8, padding: '10px 14px' }}>
              <span>✓</span>
              <div style={{ fontSize: 12, fontWeight: 700, color: 'var(--sub)' }}>No public PoC found</div>
            </div>
          )}
        </Block>

        <Block>
          <BlockTitle>CISA KEV</BlockTitle>
          {inKev ? (
            <div style={{ display: 'inline-flex', alignItems: 'center', gap: 8, background: 'rgba(208,64,96,.08)', border: '1px solid rgba(208,64,96,.25)', borderRadius: 8, padding: '10px 14px' }}>
              <span>🔥</span>
              <div>
                <div style={{ fontSize: 12, fontWeight: 700, color: 'var(--crit)' }}>In CISA KEV catalog</div>
                <div style={{ fontSize: 11, color: 'var(--sub)', marginTop: 2 }}>Actively exploited in the wild</div>
              </div>
            </div>
          ) : (
            <div style={{ display: 'inline-flex', alignItems: 'center', gap: 8, background: 'var(--card)', border: '1px solid var(--border)', borderRadius: 8, padding: '10px 14px' }}>
              <span>✓</span>
              <div>
                <div style={{ fontSize: 12, fontWeight: 700, color: 'var(--sub)' }}>Not in CISA KEV catalog</div>
                <div style={{ fontSize: 11, color: 'var(--dim)', marginTop: 2 }}>No known active exploitation</div>
              </div>
            </div>
          )}
        </Block>

        {triageEntry && (
          <Block full>
            <BlockTitle>Triage</BlockTitle>
            <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
              {triageEntry.action === 'fp'
                ? <span className="chip chip-fp" style={{ fontSize: 11, padding: '3px 10px' }}>False positive</span>
                : <span className="chip chip-ign" style={{ fontSize: 11, padding: '3px 10px' }}>Ignored{triageEntry.expires ? ` · expires ${triageEntry.expires}` : ''}</span>}
              {triageEntry.author && <span style={{ fontSize: 11, color: 'var(--dim)' }}>by <b>{triageEntry.author}</b></span>}
            </div>
            {triageEntry.note && <div style={{ marginTop: 8, fontSize: 12, color: 'var(--sub)', lineHeight: 1.6 }}>{triageEntry.note}</div>}
          </Block>
        )}

        {refs.length > 0 && (
          <Block full>
            <BlockTitle>References · {refs.length}</BlockTitle>
            {refs.map((r, i) => (
              <a key={`${r}-${i}`} href={r} target="_blank" rel="noreferrer" style={{ display: 'block', color: 'var(--accent)', fontSize: 12, marginBottom: 6, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', maxWidth: '100%' }}>{r} ↗</a>
            ))}
          </Block>
        )}

        <Block full style={{ background: 'var(--bg)' }}>
          <div style={{ fontSize: 11, color: 'var(--dim)', display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
            {loading && <span>Looking up local indexes (NVD / EPSS / KEV / PoC / OSV)…</span>}
            {!loading && enriched && sourceTags.length > 0 && (
              <span>Enriched from {sourceTags.join(' · ')}{enriched?.cve && enriched.cve !== headerId ? ` (resolved ${enriched.cve})` : ''}</span>
            )}
            {!loading && enriched && sourceTags.length === 0 && (
              <span>No local index data for {lookupId}</span>
            )}
            {!loading && !enriched && !err && lookupId && (
              <span>Lookup skipped — id not recognised</span>
            )}
            {err && <span style={{ color: 'var(--crit)' }}>Lookup failed: {err}</span>}
          </div>
        </Block>
      </div>
    </div>
  )
}
