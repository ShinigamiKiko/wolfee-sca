import {
  PROJ_COL,
  SEV_COL,
  SEV_FULL,
  buildChain,
  cveId,
  getPkgRelLabel,
  ghsaId,
  malwareId,
  normSev,
  prettyDate,
  primaryVulnId,
} from './helpers'

export const SevBadge = ({ sev }) => <span className={`sev sev-${sev}`}>{SEV_FULL[sev] || sev}</span>
export const KevTag = () => <span className="tag-kev">KEV</span>
export const PocTag = () => <span className="tag-poc">PoC</span>
export const ToxTag = () => <span className="tag-tox">TOXIC</span>
export const FixTag = ({ fix }) => (fix ? <span className="fix-tag">→ {fix}</span> : null)
export const CvssPill = ({ score }) => {
  if (score == null) return null
  const n = Number(score)
  let col = 'var(--dim)'
  let bg  = 'var(--dim-bg)'
  let bd  = 'rgba(148,170,192,.3)'
  if (n >= 9)       { col = 'var(--crit)'; bg = 'var(--crit-bg)'; bd = 'var(--crit-bd)' }
  else if (n >= 7)  { col = 'var(--high)'; bg = 'var(--high-bg)'; bd = 'var(--high-bd)' }
  else if (n >= 4)  { col = 'var(--med)';  bg = 'var(--med-bg)';  bd = 'var(--med-bd)' }
  else if (n > 0)   { col = 'var(--low)';  bg = 'var(--low-bg)';  bd = 'var(--low-bd)' }
  return <span className="cvss-pill" style={{ color: col, background: bg, borderColor: bd }}>{n.toFixed(1)}</span>
}

export const CvssDot = ({ score, size = 32 }) => {
  const n = Number(score)
  const has = Number.isFinite(n) && n > 0
  let col = 'var(--dim)'
  if (n >= 9)      col = 'var(--crit)'
  else if (n >= 7) col = 'var(--high)'
  else if (n >= 4) col = 'var(--med)'
  else if (n > 0)  col = 'var(--low)'

  const pct = has ? Math.min(100, (n / 10) * 100) : 0
  const bg = `conic-gradient(${col} ${pct}%, rgba(138,160,188,.15) 0)`

  const inner = size - 4
  const isFull = has && n >= 10
  const fontSize = isFull
    ? Math.max(8, Math.floor(inner * 0.34))
    : Math.max(9, Math.floor(inner * 0.42))

  return (
    <div
      title={has ? `CVSS ${n.toFixed(1)}` : 'CVSS unknown'}
      style={{
        width: size, height: size, borderRadius: '50%',
        background: bg,
        display: 'inline-flex', alignItems: 'center', justifyContent: 'center',
        flexShrink: 0,
      }}
    >
      <div style={{
        width: inner, height: inner, borderRadius: '50%',
        background: 'var(--white)',
        display: 'flex', alignItems: 'center', justifyContent: 'center',
        fontFamily: 'var(--mono)', fontSize, fontWeight: 700, lineHeight: 1,
        color: has ? col : 'var(--dim)',
        letterSpacing: '-0.02em',
      }}>
        {has ? n.toFixed(1) : '—'}
      </div>
    </div>
  )
}

const relBadgeStyle = rel => ({
  fontSize: 10,
  fontWeight: 700,
  color: rel.key === 'direct' ? 'var(--safe)' : rel.key === 'mixed' ? 'var(--high)' : 'var(--sub)',
  background: rel.key === 'direct' ? 'rgba(26,138,90,.08)' : rel.key === 'mixed' ? 'rgba(200,112,48,.08)' : 'var(--card)',
  border: '1px solid var(--border)',
  borderRadius: 5,
  padding: '2px 8px',
  textTransform: 'uppercase',
  letterSpacing: '.04em',
})

function DepChain({ pkg, projects }) {
  const rel = getPkgRelLabel(pkg)
  if (rel.key === 'direct') return null

  const { chain } = buildChain(pkg.pkg, projects)
  if (chain.length <= 1) return null

  return (
    <div style={{ display:'flex', alignItems:'center', gap:4, marginTop:4, flexWrap:'wrap' }}>
      {chain.slice(0, -1).map((name, i) => (
        <span key={`${name}-${i}`} style={{ display:'inline-flex', alignItems:'center', gap:3 }}>
          <span style={{
            fontFamily:'var(--mono)',
            fontSize:10,
            fontWeight:i===0 ? 700 : 400,
            color:i===0 ? 'var(--safe)' : 'var(--sub)',
          }}>{name}</span>
          <span style={{ color:'var(--dim)', fontSize:9 }}>→</span>
        </span>
      ))}
      <span style={{ fontFamily:'var(--mono)', fontSize:10, fontWeight:700, color:'var(--crit)' }}>
        {chain[chain.length - 1]}
      </span>
    </div>
  )
}

function CveBlocks({ v, pkg }) {
  const sev = normSev(v)
  const score = v?.cvss?.cvss3?.score ?? v?.cvss?.cvss4?.score ?? v?.cvss?.cvss2?.score
  const ghsa = ghsaId(v)
  const mal = malwareId(v)
  const epss = v?.epss?.epss
  const col = SEV_COL[sev]
  const epssCol = epss > 0.5 ? 'var(--crit)' : epss > 0.1 ? 'var(--high)' : 'var(--dim)'

  const Stat = ({ title, children, style }) => (
    <div style={{
      flex:'1 1 0', minWidth:110,
      background:'var(--white)', border:'1px solid var(--border)', borderRadius:9,
      padding:'10px 12px', display:'flex', flexDirection:'column', gap:4, ...style,
    }}>
      <div style={{ fontSize:9, fontWeight:700, color:'var(--dim)', textTransform:'uppercase', letterSpacing:'.08em' }}>{title}</div>
      <div>{children}</div>
    </div>
  )

  return (
    <>
      <div style={{ display:'flex', gap:8, flexWrap:'wrap', marginBottom:10 }}>
        <Stat title="CVSS v3.1">
          <div style={{ display:'flex', alignItems:'baseline', gap:6 }}>
            <span style={{ fontFamily:'var(--mono)', fontSize:20, fontWeight:700, color:col, lineHeight:1 }}>
              {typeof score === 'number' ? score.toFixed(1) : '—'}
            </span>
            <SevBadge sev={sev} />
          </div>
        </Stat>

        <Stat title="EPSS">
          {v?.epss ? (
            <div style={{ display:'flex', alignItems:'center', gap:6 }}>
              <span style={{ fontFamily:'var(--mono)', fontSize:13, fontWeight:700, color:epssCol }}>{(v.epss.epss * 100).toFixed(2)}%</span>
              <span style={{ fontSize:10, color:'var(--sub)' }}>{Math.round((v.epss.percentile || 0) * 100)}th</span>
            </div>
          ) : <span style={{ fontSize:12, color:'var(--dim)' }}>—</span>}
        </Stat>

        <Stat title="CISA KEV" style={v?.inKev ? { background:'rgba(208,64,96,.06)', borderColor:'rgba(208,64,96,.3)' } : undefined}>
          {v?.inKev
            ? <span style={{ fontSize:12, fontWeight:700, color:'var(--crit)' }}>🔥 In KEV</span>
            : <span style={{ fontSize:12, color:'var(--safe)', fontWeight:600 }}>✓ Not listed</span>}
        </Stat>

        <Stat title="Public PoC" style={v?.pocs?.length > 0 ? { background:'rgba(200,112,48,.06)', borderColor:'rgba(200,112,48,.3)' } : undefined}>
          {v?.pocs?.length > 0
            ? <span style={{ fontSize:12, fontWeight:700, color:'var(--high)' }}>💥 {v.pocs.length} found</span>
            : <span style={{ fontSize:12, color:'var(--dim)' }}>None</span>}
        </Stat>

        <Stat title="Fix">
          {v?.fix
            ? <span style={{ fontFamily:'var(--mono)', fontSize:12, fontWeight:700, color:'var(--safe)' }}>{v.fix}</span>
            : <span style={{ fontSize:12, color:'var(--crit)', fontWeight:600 }}>⚠ None</span>}
        </Stat>

        <Stat title="Published">
          <span style={{ fontSize:11, color:'var(--sub)' }}>{v?.published ? prettyDate(v.published) : '—'}</span>
        </Stat>
      </div>

      <div className="vg-dgrid">
        <div className="vg-block vg-block--full">
          <div className="vg-block__title">Description</div>
          <div style={{ fontSize:12, lineHeight:1.7, color:'var(--text)' }}>{v?.details || v?.summary || '—'}</div>
          {(ghsa || mal || cveId(v)) && <div style={{ marginTop:8, display:'flex', gap:6, flexWrap:'wrap' }}>{cveId(v) && <span style={{ fontFamily:'var(--mono)', fontSize:10, padding:'2px 7px', borderRadius:4, background:'var(--card)', border:'1px solid var(--border)' }}>{cveId(v)}</span>}{ghsa && <span style={{ fontFamily:'var(--mono)', fontSize:10, padding:'2px 7px', borderRadius:4, background:'var(--card)', border:'1px solid var(--border)' }}>{ghsa}</span>}{mal && <span style={{ fontFamily:'var(--mono)', fontSize:10, padding:'2px 7px', borderRadius:4, background:'var(--bg)', color:'var(--dim)', border:'1px solid var(--border)' }}>{mal}</span>}</div>}
        </div>

        {v?.fix && (
          <div className="vg-block vg-block--full">
            <div className="vg-block__title">Remediation</div>
            <div style={{ fontSize:12, color:'var(--sub)', lineHeight:1.7 }}>
              Upgrade <b style={{ fontFamily:'var(--mono)', color:'var(--text)' }}>{pkg}</b> to <b style={{ fontFamily:'var(--mono)', color:'var(--safe)' }}>{v.fix}</b> or later.
            </div>
          </div>
        )}

        {v?.pocs?.length > 0 && <div className="vg-block vg-block--full"><div className="vg-block__title">Public exploits (PoC)</div>{v.pocs.map((p, i) => <a key={i} href={p.url} target="_blank" rel="noreferrer" className="poc-chip">{p.name} ⭐ {p.stars}</a>)}</div>}
        {(v?.refs || []).length > 0 && <div className="vg-block vg-block--full"><div className="vg-block__title">References</div>{v.refs.map((r, i) => <a key={i} href={r} target="_blank" rel="noreferrer" className="ref-a">{r} ↗</a>)}</div>}
      </div>
    </>
  )
}

export function ProjectsBar({ title, rows }) {
  if (!rows?.length) return null
  return <div className="vg__pb"><div className="vg__pb-head"><span>{title}</span><span className="vg__pb-cnt">{rows.length} project{rows.length !== 1 ? 's' : ''}</span></div><div className="vg__pb-rows">{rows.map((r, i) => <div key={i} className="vg__pb-row"><div className="vg__pb-proj"><div className="vg__pb-dot" style={{ background: PROJ_COL[r.proj] || 'var(--accent)' }} />{r.proj}</div><div className="vg__pb-pkg">{r.pkg}</div><div className="vg__pb-ver">{r.ver}</div></div>)}</div></div>
}

export function PkgMid({ pkg, openCve, onToggleCve, onSelectCve, projects }) {
  const col = SEV_COL[pkg.topSev] || SEV_COL.U
  const rel = getPkgRelLabel(pkg)

  return (
    <>
      <div className="mc-head">
        <div className="mc-head__bar" style={{ background:col }} />
        <div>
          <div className="mc-head__title">{pkg.pkg}<SevBadge sev={pkg.topSev} /></div>
          <div className="mc-head__meta">{pkg.ver} · {pkg.vulns.length} CVE{pkg.vulns.length !== 1 ? 's' : ''}</div>
          <div style={{ marginTop:5 }}><span style={relBadgeStyle(rel)}>{rel.label}</span></div>
          <DepChain pkg={pkg} projects={projects} />
        </div>
      </div>

      {pkg.vulns.map(v => {
        const vid = primaryVulnId(v)
        const ghsa = ghsaId(v)
        const mal = malwareId(v)
        const sev = normSev(v)
        const score = v?.cvss?.cvss3?.score ?? v?.cvss?.cvss4?.score ?? v?.cvss?.cvss2?.score
        const isOpen = openCve === vid
        return <div key={vid} className="mc-item"><div className={`mc-item__hdr${isOpen ? ' open' : ''}`} onClick={() => { onToggleCve(vid); if (onSelectCve) onSelectCve({ v, pkg: pkg.pkg, pkgVer: pkg.ver, occ: pkg.occurrences, sev, score }, true) }}><div className="mc-item__bar" style={{ background: SEV_COL[sev] }} /><CvssDot score={score} size={30} /><div className="mc-item__body"><div className="mc-item__id">{vid}{ghsa && ghsa !== vid && <span style={{ marginLeft:6, fontFamily:'var(--mono)', fontSize:10, fontWeight:400, color:'var(--dim)' }}>{ghsa}</span>}{mal && mal !== vid && mal !== ghsa && <span style={{ marginLeft:6, fontFamily:'var(--mono)', fontSize:10, fontWeight:400, color:'var(--dim)' }}>{mal}</span>}</div><div className="mc-item__sum">{v?.summary}</div></div><div className="mc-item__right"><SevBadge sev={sev} /><div style={{ display:'flex', gap:3 }}>{v?.inKev && <KevTag />}{v?.pocs?.length > 0 && <PocTag />}{v?.fix && <FixTag fix={v.fix} />}</div><span className="mc-item__chev" style={{ transform: isOpen ? 'rotate(180deg)' : '' }}>▼</span></div></div>{isOpen && <div className="mc-item__detail"><CveBlocks v={v} pkg={pkg.pkg} /></div>}</div>
      })}
    </>
  )
}

export function CveMid({ v, pkg }) {
  const vid = primaryVulnId(v)
  const sev = normSev(v)
  const ghsa = ghsaId(v)
  const mal = malwareId(v)
  const col = SEV_COL[sev]
  const nvdLink = vid?.startsWith?.('CVE-') ? `https://nvd.nist.gov/vuln/detail/${vid}` : null
  const ghsaLink = ghsa ? `https://github.com/advisories/${ghsa}` : null

  return (
    <div className="vg-cve-detail">
      <div className="vg-cve-detail__header">
        <div className="vg-cve-detail__hdr-top">
          <div className="vg-cve-detail__hdr-bar" style={{ background:col }} />
          <div style={{ flex:1 }}>
            <div className="vg-cve-detail__id">
              {vid}
              <SevBadge sev={sev} />
              {ghsa && ghsa !== vid && (
                <span style={{ fontFamily:'var(--mono)', fontSize:10, padding:'2px 7px', borderRadius:4, background:'var(--low-bg)', color:'var(--low)', border:'1px solid var(--low-bd)' }}>
                  {ghsa}
                </span>
              )}
              {mal && mal !== vid && mal !== ghsa && (
                <span style={{ fontFamily:'var(--mono)', fontSize:10, padding:'2px 7px', borderRadius:4, background:'var(--bg)', color:'var(--dim)', border:'1px solid var(--border)' }}>
                  {mal}
                </span>
              )}
              {v?.inKev && <KevTag />}
              {v?.pocs?.length > 0 && <PocTag />}
            </div>
            <div className="vg-cve-detail__sum">{v?.summary}</div>
            {pkg && <div className="vg-cve-detail__pkg">{pkg}</div>}
          </div>
          <div className="vg-cve-detail__links">
            {nvdLink && <a href={nvdLink} target="_blank" rel="noreferrer" className="btn-sm">NVD ↗</a>}
            {ghsaLink && <a href={ghsaLink} target="_blank" rel="noreferrer" className="btn-sm">Advisory ↗</a>}
          </div>
        </div>
      </div>
      <CveBlocks v={v} pkg={pkg} />
    </div>
  )
}
