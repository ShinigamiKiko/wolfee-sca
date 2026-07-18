import { useMemo, useState, useEffect, useCallback, useRef } from 'react'
import TriageModal from './TriageModal'
import DotMenu from './DotMenu'
import VulnDetailsPage from './VulnDetailsPage'
import PkgInfo from './PkgInfo'
import LibModal from './LibModal'
import { buildChain } from './chain'
import { addTriage, removeTriage, fetchTriage } from '../../lib/api'
import { BG, COL, ghsaOf, malwareOf, normalizeSeverity, packageTopSeverity, primaryVulnId, sameVuln, vulnIdentity } from './utils'
import Pagination, { paginate } from '../../components/Pagination'
import './_triage.scss'

const PAGE_SIZE = 40

function matchesVulnQuery(vulns, cq) {
  if (!cq) return true
  return vulns.some(v => {
    if (!v) return false
    const aliases = Array.isArray(v.aliases) ? v.aliases : []
    return (vulnIdentity(v) || '').toLowerCase().includes(cq)
      || (v.id    || '').toLowerCase().includes(cq)
      || (v.cve   || '').toLowerCase().includes(cq)
      || (v.ghsa  || '').toLowerCase().includes(cq)
      || (v.summary || '').toLowerCase().includes(cq)
      || (v.details  || '').toLowerCase().includes(cq)
      || aliases.some(a => (a || '').toLowerCase().includes(cq))
  })
}

const SevBadge = ({ sev }) => (
  <span style={{ fontSize: 10, fontWeight: 700, padding: '2px 8px', borderRadius: 4, background: BG[sev] || BG.UNKNOWN, color: COL[sev] || COL.UNKNOWN, whiteSpace: 'nowrap' }}>
    {sev}
  </span>
)

const vulnCountForPkg = (pkg) => {
  const listed = (pkg?.vulns || []).length
  if (listed > 0) return listed
  if (pkg?.malware?.found) return 1
  if (pkg?.toxic?.found) return 1
  return pkg?.vulnCount || 0
}

export default function VulnsTab({ project: p, allProjects = [], store }) {
  const [open, setOpen] = useState(new Set())
  const [selected, setSelected] = useState(null)
  const [openPkg, setOpenPkg] = useState(null)
  const [pkgQ, setPkgQ] = useState('')
  const [cveQ, setCveQ] = useState('')
  const [triageModal, setTriageModal] = useState(null)
  const [localTriaged, setLocalTriaged] = useState([])
  const [page, setPage] = useState(1)
  useEffect(() => { setPage(1) }, [pkgQ, cveQ])
  const triaged = store?.triageByProject?.[p.id] || localTriaged
  const storeRef = useRef(store)
  storeRef.current = store
  const pidRef = useRef(p.id)
  pidRef.current = p.id
  const setTriaged = useCallback((updater) => {
    if (typeof updater === 'function') {
      setLocalTriaged(prev => updater(storeRef.current?.triageByProject?.[pidRef.current] || prev))
    } else {
      setLocalTriaged(updater)
    }
  }, [])
  const [triageErr, setTriageErr] = useState(null)

  const apiId = p?._uuid || p?.id

  useEffect(() => {
    if (!apiId) return
    let cancelled = false
    fetchTriage(apiId).then(entries => {
      if (cancelled) return
      setTriaged(entries || [])
      if (store?.syncTriageForProject) store.syncTriageForProject(p.id, entries || [])
    }).catch(() => {})
    return () => { cancelled = true }
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [apiId])

  const triagedMap = useMemo(() => {
    const m = {}
    triaged.forEach(e => {
      const key = `${e.vulnId?.toUpperCase()}::${e.pkg}@${e.ver}`
      m[key] = e
    })
    return m
  }, [triaged])

  const getTriageEntry = (v, pkg) => {
    const id = primaryVulnId(v)
    const cve = v?.cve || ''
    const ghsa = ghsaOf(v)
    const pkgKey = `${pkg.pkg}@${pkg.ver}`
    return triagedMap[`${id?.toUpperCase()}::${pkgKey}`]
      || triagedMap[`${cve?.toUpperCase()}::${pkgKey}`]
      || triagedMap[`${ghsa?.toUpperCase()}::${pkgKey}`]
      || null
  }

  const handleSaveTriage = useCallback(async ({ vulnId, note, action, expires }) => {
    const pkg = triageModal?.pkg?.pkg
    const ver = triageModal?.pkg?.ver
    const entry = { vulnId, note, action, expires, author: 'me', pkg, ver }
    try {
      await addTriage(apiId, entry)
      setTriaged(prev => {
        const filtered = prev.filter(e => !(e.vulnId?.toUpperCase() === vulnId?.toUpperCase() && e.pkg === pkg && e.ver === ver))
        const next = [...filtered, entry]
        if (store?.syncTriageForProject) store.syncTriageForProject(p.id, next)
        return next
      })
    } catch (e) {
      setTriageErr(e.message)
    }
    setTriageModal(null)
  }, [apiId, triageModal, store, p.id])

  const handleRemoveTriage = useCallback(async ({ vulnId, pkg, ver }) => {
    try {
      await removeTriage(apiId, vulnId, pkg, ver)
      setTriaged(prev => {
        const next = prev.filter(e => !(e.vulnId?.toUpperCase() === vulnId?.toUpperCase() && e.pkg === pkg && e.ver === ver))
        if (store?.syncTriageForProject) store.syncTriageForProject(p.id, next)
        return next
      })
    } catch (e) {
      setTriageErr(e.message)
    }
  }, [apiId, store, p.id])

  const vulnPkgs = (p.scanResults || []).filter(d => d.malware?.found || d.toxic?.found || d.vulns?.some(v => vulnIdentity(v)) || (d.vulnCount || 0) > 0)
  const sortedAll = [...vulnPkgs].sort((a, b) => {
    const aScore = Math.max(...(a.vulns || []).map(v => (v.cvss?.cvss3?.score ?? v.cvss?.cvss4?.score ?? v.cvss?.cvss2?.score ?? 0)), 0)
    const bScore = Math.max(...(b.vulns || []).map(v => (v.cvss?.cvss3?.score ?? v.cvss?.cvss4?.score ?? v.cvss?.cvss2?.score ?? 0)), 0)
    return bScore - aScore
  })

  const sorted = sortedAll.filter(pkg => {
    const hasUntriaged = (pkg.vulns || []).some(v => !getTriageEntry(v, pkg))
    if (!hasUntriaged && (pkg.vulns || []).length > 0) return false
    const pq = pkgQ.trim().toLowerCase()
    const cq = cveQ.trim().toLowerCase()
    if (pq && !pkg.pkg.toLowerCase().includes(pq)) return false
      if (cq) {
        const vulns = pkg.vulns || []
        if (vulns.length === 0 && vulnCountForPkg(pkg) > 0) return true
        if (!matchesVulnQuery(vulns, cq)) {
          const malwareText = [pkg.malware?.id, pkg.malware?.summary, pkg.malware?.reference, pkg.malware?.found ? 'malware' : ''].filter(Boolean).join(' ').toLowerCase()
          const toxicText = [pkg.toxic?.problemType, pkg.toxic?.description, pkg.toxic?.found ? 'toxic' : ''].filter(Boolean).join(' ').toLowerCase()
          if (!malwareText.includes(cq) && !toxicText.includes(cq)) return false
        }
      }
      return true
    })

  const relatedBySelected = useMemo(() => {
    if (!selected) return []
    const rows = []
    for (const proj of allProjects) {
      if (!proj?.scanResults?.length) continue
      for (const pkg of proj.scanResults) {
        for (const v of pkg.vulns || []) {
          if (!sameVuln(selected.vuln, v)) continue
          if (proj.id === p.id && pkg.pkg === selected.pkg.pkg && pkg.ver === selected.pkg.ver) continue
          rows.push({ project: proj.name, pkg: pkg.pkg, ver: pkg.ver, sev: normalizeSeverity(v) })
          break
        }
      }
    }
    return rows
  }, [selected, allProjects, p.id])

  if (p.st === 'scanning') return <div style={{ padding: '60px', textAlign: 'center' }}><span className="spin-ico" style={{ fontSize: 24, display: 'block', color: 'var(--sub)' }}>↻</span></div>
  if (!p.scanResults?.length && p.st !== 'scanned') return <div style={{ padding: '60px', textAlign: 'center', fontSize: 12, color: 'var(--dim)' }}>Run a scan to see vulnerabilities</div>

  if (selected) {
    return <VulnDetailsPage item={selected} related={relatedBySelected} onBack={() => setSelected(null)} project={p} allProjects={allProjects} />
  }

  const toggle = i => setOpen(prev => { const s = new Set(prev); s.has(i) ? s.delete(i) : s.add(i); return s })

  return (
    <div>
      {triageErr && <div style={{ marginBottom: 12, padding: '8px 12px', borderRadius: 8, background: 'rgba(224,40,74,.08)', border: '1px solid rgba(224,40,74,.2)', fontSize: 12, color: 'var(--crit)', display: 'flex', justifyContent: 'space-between' }}>{triageErr}<button onClick={() => setTriageErr(null)} style={{ border: 'none', background: 'none', cursor: 'pointer', color: 'var(--crit)', fontSize: 14 }}>✕</button></div>}

      <>
        {!vulnPkgs.length ? <div style={{ padding: '60px', textAlign: 'center', fontSize: 12, color: 'var(--safe)' }}>✓ No vulnerabilities found</div> : <>
          <div style={{ display: 'flex', gap: 8, marginBottom: 12, flexWrap: 'wrap' }}>
            <div style={{ position: 'relative', flex: '1 1 200px' }}><span style={{ position: 'absolute', left: 10, top: '50%', transform: 'translateY(-50%)', fontSize: 11, color: 'var(--dim)', pointerEvents: 'none', fontWeight: 600 }}>PKG</span><input type="text" value={pkgQ} onChange={e => { setPkgQ(e.target.value); setOpen(new Set()) }} placeholder="Search package..." style={{ width: '100%', height: 34, padding: '0 12px 0 40px', border: '1px solid var(--border)', borderRadius: 8, fontFamily: 'var(--sans)', fontSize: 12, color: 'var(--text)', background: 'var(--white)', outline: 'none' }} onFocus={e => e.target.style.borderColor = 'var(--accent)'} onBlur={e => e.target.style.borderColor = 'var(--border)'} />{pkgQ && <button onClick={() => setPkgQ('')} style={{ position: 'absolute', right: 8, top: '50%', transform: 'translateY(-50%)', border: 'none', background: 'none', cursor: 'pointer', fontSize: 13, color: 'var(--dim)', lineHeight: 1 }}>✕</button>}</div>
            <div style={{ position: 'relative', flex: '1 1 200px' }}><span style={{ position: 'absolute', left: 10, top: '50%', transform: 'translateY(-50%)', fontSize: 11, color: 'var(--dim)', pointerEvents: 'none', fontWeight: 600 }}>VULN</span><input type="text" value={cveQ} onChange={e => { setCveQ(e.target.value); setOpen(new Set()) }} placeholder="Search CVE / GHSA / keyword..." style={{ width: '100%', height: 34, padding: '0 12px 0 48px', border: '1px solid var(--border)', borderRadius: 8, fontFamily: 'var(--sans)', fontSize: 12, color: 'var(--text)', background: 'var(--white)', outline: 'none' }} onFocus={e => e.target.style.borderColor = 'var(--accent)'} onBlur={e => e.target.style.borderColor = 'var(--border)'} />{cveQ && <button onClick={() => setCveQ('')} style={{ position: 'absolute', right: 8, top: '50%', transform: 'translateY(-50%)', border: 'none', background: 'none', cursor: 'pointer', fontSize: 13, color: 'var(--dim)', lineHeight: 1 }}>✕</button>}</div>
          </div>

          <div style={{ fontSize: 12, color: 'var(--sub)', marginBottom: 14, display: 'flex', alignItems: 'center', gap: 8 }}><b style={{ color: 'var(--text)' }}>{sorted.reduce((n, pkg) => n + Math.max(pkg.vulns?.length || 0, vulnCountForPkg(pkg)), 0)}</b> vulnerabilities in <b style={{ color: 'var(--text)' }}>{sorted.length}</b> packages — sorted by CVSS ↓{(pkgQ || cveQ) && <span style={{ color: 'var(--accent)', fontSize: 11 }}>(filtered)</span>}</div>

          {paginate(sorted, page, PAGE_SIZE).pageItems.map((pkg, pi) => {
            const pkgKey = `${pkg.pkg}@${pkg.ver}`
            const isOpen = open.has(pkgKey) || !!cveQ.trim()
            const vulnsAll = [...(pkg.vulns || [])].sort((a, b) => {
              const as = a.cvss?.cvss3?.score ?? a.cvss?.cvss4?.score ?? a.cvss?.cvss2?.score ?? 0
              const bs = b.cvss?.cvss3?.score ?? b.cvss?.cvss4?.score ?? b.cvss?.cvss2?.score ?? 0
              return bs - as
            })
            const cq2 = cveQ.trim().toLowerCase()
            const vulns = vulnsAll.filter(v => !getTriageEntry(v, pkg)).filter(v => matchesVulnQuery([v], cq2))

            if (vulnsAll.length > 0 && vulns.length === 0 && !cq2) return null
            const top = packageTopSeverity(pkg)
            const total = Math.max((vulns || []).length, vulnCountForPkg(pkg))
            return (
              <div key={pkgKey} style={{ background: 'var(--white)', border: '1px solid var(--border)', borderRadius: 11, overflow: 'hidden', marginBottom: 10 }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 0, userSelect: 'none' }}>
                  <div
                    style={{ padding: '12px 2px 12px 10px', cursor: 'pointer', flexShrink: 0, display: 'flex', alignItems: 'center' }}
                    onClick={e => { e.stopPropagation(); toggle(pkgKey) }}
                  >
                    <span aria-hidden style={{ fontSize: 7, color: 'var(--dim)', transition: 'transform .2s', display: 'inline-block', transform: isOpen ? 'rotate(90deg)' : 'none', width: 8, textAlign: 'center' }}>▶</span>
                  </div>
                  <div style={{ width: 4, borderRadius: 2, alignSelf: 'stretch', flexShrink: 0, background: COL[pkg.topSev] || 'var(--dim)', margin: '8px 0', marginLeft: 4 }} />
                  <div
                    style={{ flex: 1, display: 'flex', alignItems: 'center', gap: 8, minWidth: 0, flexWrap: 'wrap', padding: '12px 10px', cursor: 'pointer', transition: 'background .12s' }}
                    onClick={() => setOpenPkg({ pkg })}
                    onMouseEnter={e => e.currentTarget.style.background = 'var(--hover)'}
                    onMouseLeave={e => e.currentTarget.style.background = ''}
                  >
                    <span style={{ fontSize: 15, fontWeight: 800, letterSpacing: '-.3px' }}>{pkg.pkg}</span>
                    <span style={{ fontFamily: 'var(--mono)', fontSize: 12, color: 'var(--sub)' }}>{pkg.ver}</span>
                    {pkg.malware?.found && <span style={{ fontSize: 9, fontWeight: 700, padding: '2px 7px', borderRadius: 4, background: 'rgba(224,40,74,.14)', color: 'var(--crit)', border: '1px solid var(--crit)' }}>Malware</span>}
                  </div>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexShrink: 0, padding: '12px 16px 12px 0' }}>
                    <span style={{ fontSize: 10, fontWeight: 700, padding: '2px 7px', borderRadius: 4, background: pkg.rel === 'direct' ? 'rgba(42,106,170,.1)' : 'var(--card)', color: pkg.rel === 'direct' ? 'var(--low)' : 'var(--dim)', border: pkg.rel === 'direct' ? 'none' : '1px solid var(--border)' }}>{pkg.rel || '—'}</span>
                    <span style={{ fontSize: 11, fontWeight: 700, padding: '3px 9px', borderRadius: 6, background: BG[top] || BG.UNKNOWN, color: COL[top] || COL.UNKNOWN, border: `1px solid color-mix(in srgb, ${COL[top] || COL.UNKNOWN} 20%, transparent)` }}>{pkg.vulns?.length === 0 && !pkg.malware?.found && pkg.toxic?.found ? '1 toxic' : `${total} vuln${total !== 1 ? 's' : ''}`}</span>
                  </div>
                </div>

                {isOpen && (
                  <div>
                    {vulns.length === 0 && (
                      pkg.malware?.found ? (() => {
                        const mid = pkg.malware.id || 'MAL'
                        const malVuln = { id: mid, cve: '', ghsa: '', summary: pkg.malware.summary || 'Package flagged as malware (intentionally malicious).', details: pkg.malware.summary || '', severity: 'CRITICAL', isMalware: true, malwareRef: pkg.malware.id || '', aliases: pkg.malware.id ? [pkg.malware.id] : [], refs: pkg.malware.reference ? [pkg.malware.reference] : [] }
                        return (
                          <div style={{ display: 'flex', alignItems: 'center', gap: 10, padding: '10px 16px', cursor: 'pointer', transition: 'background .1s' }} onClick={e => { e.stopPropagation(); setSelected({ vuln: malVuln, pkg }) }} onMouseEnter={e => e.currentTarget.style.background = 'var(--hover)'} onMouseLeave={e => e.currentTarget.style.background = ''}>
                            <div style={{ width: 3, borderRadius: 2, alignSelf: 'stretch', flexShrink: 0, background: COL.CRITICAL }} />
                            <div style={{ display: 'flex', alignItems: 'center', gap: 5, minWidth: 220 }}><span style={{ fontFamily: 'var(--mono)', fontSize: 11, fontWeight: 700, color: 'var(--accent)' }}>{mid}</span></div>
                            <div style={{ flex: 1, fontSize: 11, color: 'var(--sub)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{malVuln.summary}</div>
                            <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexShrink: 0 }}>
                              <span style={{ fontSize: 9, fontWeight: 700, padding: '2px 6px', borderRadius: 4, background: 'rgba(224,40,74,.06)', color: 'var(--sub)', border: '1px solid rgba(224,40,74,.18)' }}>Malware</span>
                              <SevBadge sev="CRITICAL" />
                            </div>
                          </div>
                        )
                      })() : pkg.toxic?.found ? (() => {
                        const toxicId = pkg.toxic.problemType || 'TOXIC'
                        const toxicVuln = { id: toxicId, cve: '', ghsa: '', summary: pkg.toxic.description || `Package flagged as toxic${pkg.toxic.problemType ? ` (${pkg.toxic.problemType})` : ''}.`, details: pkg.toxic.description || '', severity: 'UNKNOWN', isToxic: true, aliases: [], refs: pkg.toxic.commitLink ? [pkg.toxic.commitLink] : [] }
                        return (
                          <div style={{ display: 'flex', alignItems: 'center', gap: 10, padding: '10px 16px', cursor: 'pointer', transition: 'background .1s' }} onClick={e => { e.stopPropagation(); setSelected({ vuln: toxicVuln, pkg }) }} onMouseEnter={e => e.currentTarget.style.background = 'var(--hover)'} onMouseLeave={e => e.currentTarget.style.background = ''}>
                            <div style={{ width: 3, borderRadius: 2, alignSelf: 'stretch', flexShrink: 0, background: COL.UNKNOWN || 'var(--dim)' }} />
                            <div style={{ display: 'flex', alignItems: 'center', gap: 5, minWidth: 220 }}><span style={{ fontFamily: 'var(--mono)', fontSize: 11, fontWeight: 700, color: 'var(--accent)' }}>{toxicId}</span></div>
                            <div style={{ flex: 1, fontSize: 11, color: 'var(--sub)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{toxicVuln.summary}</div>
                            <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexShrink: 0 }}>
                              <span style={{ fontSize: 9, fontWeight: 700, padding: '2px 6px', borderRadius: 4, background: 'rgba(208,64,96,.06)', color: 'var(--crit)', border: '1px solid rgba(208,64,96,.25)' }}>Toxic</span>
                              <SevBadge sev="UNKNOWN" />
                            </div>
                          </div>
                        )
                      })() : <div style={{ padding: '12px 16px', fontSize: 12, color: 'var(--dim)' }}>CVE list is not present in scan payload for this package, but vulnerability count was reported.</div>
                    )}
                    {vulns.map((v, vi) => {
                      const sev = normalizeSeverity(v)
                      const id = primaryVulnId(v)
                      const ghsa = ghsaOf(v)
                      const mal = malwareOf(v, pkg)
                      const te = getTriageEntry(v, pkg)
                      const hasFix = v?.fixAvailable || !!(v?.fixedVersion) || !!(v?.fix)
                      return (
                        <div key={vi} className={te ? 'vuln-cve-row--triaged' : ''} style={{ display: 'flex', alignItems: 'center', gap: 10, padding: '10px 16px', borderBottom: vi < vulns.length - 1 ? '1px solid var(--border)' : 'none', cursor: 'pointer', transition: 'background .1s' }} onClick={e => { e.stopPropagation(); setSelected({ vuln: v, pkg }) }} onMouseEnter={e => e.currentTarget.style.background = 'var(--hover)'} onMouseLeave={e => e.currentTarget.style.background = ''}>
                          <div style={{ width: 3, borderRadius: 2, alignSelf: 'stretch', flexShrink: 0, background: COL[sev] || 'var(--dim)' }} />
                          <div style={{ display: 'flex', alignItems: 'center', gap: 5, minWidth: 220 }}>
                            <span style={{ fontFamily: 'var(--mono)', fontSize: 11, fontWeight: 700, color: 'var(--accent)' }}>{id || '—'}</span>
                            {String(v?.delta || '').toUpperCase() === 'NEW' && <span title="New since the previous scan" style={{ fontSize: 9, fontWeight: 800, letterSpacing: '.02em', padding: '1px 5px', borderRadius: 4, background: 'rgba(26,95,255,.1)', color: 'var(--accent)', border: '1px solid rgba(26,95,255,.25)' }}>NEW</span>}
                            {ghsa && ghsa !== id && <span style={{ fontFamily: 'var(--mono)', fontSize: 10, color: 'var(--dim)' }}>{ghsa}</span>}
                            {mal && mal !== id && mal !== ghsa && <span style={{ fontFamily: 'var(--mono)', fontSize: 10, color: 'var(--dim)' }}>{mal}</span>}
                            {v?.fromGrype && <span title="Added by Grype helper" style={{ fontSize: 9, fontWeight: 800, padding: '1px 5px', borderRadius: 4, background: 'rgba(26,95,255,.1)', color: 'var(--accent)', border: '1px solid rgba(26,95,255,.25)' }}>G</span>}
                            <span title={hasFix ? `Fix available${v.fixedVersion ? ': ' + v.fixedVersion : ''}` : 'No fix available'} style={{ width: 7, height: 7, borderRadius: '50%', flexShrink: 0, display: 'inline-block', background: hasFix ? 'var(--safe)' : 'rgba(224,40,74,.35)', boxShadow: hasFix ? '0 0 0 2px rgba(10,158,126,.15)' : '0 0 0 2px rgba(224,40,74,.1)' }} />
                          </div>
                          <div style={{ flex: 1 }} />
                          <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexShrink: 0 }}>
                            {te?.action === 'fp' && <span className="chip chip-fp" style={{ fontSize: 9, padding: '2px 6px' }}>FP</span>}
                            {te?.action === 'ignore' && <span className="chip chip-ign" style={{ fontSize: 9, padding: '2px 6px' }}>IGN{te.expires ? ` · ${te.expires}` : ''}</span>}
                            {v?.suppressed && !te && <span style={{ fontSize: 9, fontWeight: 700, padding: '2px 6px', borderRadius: 4, background: 'rgba(100,100,100,.1)', color: 'var(--dim)', border: '1px solid rgba(100,100,100,.2)' }}>suppressed</span>}
                            <SevBadge sev={sev} />
                            <DotMenu items={[{ label: 'Mark as false positive', onClick: () => setTriageModal({ vuln: v, pkg }) }, { label: 'Temporary ignore', onClick: () => setTriageModal({ vuln: v, pkg }) }, ...(te ? [{ label: 'Remove triage', danger: true, dividerBefore: true, onClick: () => handleRemoveTriage({ vulnId: primaryVulnId(v), pkg: pkg.pkg, ver: pkg.ver }) }] : [])]} />
                          </div>
                        </div>
                      )
                    })}
                  </div>
                )}
              </div>
            )
          })}
          <Pagination
            page={page}
            pageCount={Math.max(1, Math.ceil(sorted.length / PAGE_SIZE))}
            total={sorted.length}
            pageSize={PAGE_SIZE}
            onChange={(n) => { setPage(n); setOpen(new Set()) }}
          />
          {sorted.length === 0 && (pkgQ || cveQ) && <div style={{ padding: '40px', textAlign: 'center', fontSize: 12, color: 'var(--dim)' }}>No vulnerabilities match your search</div>}
        </>}
      </>

      {triageModal && <TriageModal vuln={triageModal.vuln} pkg={triageModal.pkg} onClose={() => setTriageModal(null)} onSave={handleSaveTriage} />}

      {openPkg && (
        <LibModal
          pkg={openPkg.pkg}
          project={p}
          onClose={() => setOpenPkg(null)}
        />
      )}
    </div>
  )
}
