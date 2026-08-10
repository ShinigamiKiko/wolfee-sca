import { useEffect, useMemo, useRef, useState, useCallback } from 'react'
import Pagination, { paginate } from '../../components/Pagination'
import {
  listImageScans, uploadImageScan, getImageScan, deleteImageScan,
  fetchTriage, addTriage, removeTriage,
} from '../../lib/api'
import { parseImageReport, summarizeSeverities, SEV_COLORS, SEV_BG } from './parser'
import { BG, COL } from '../Vulns/utils'
import DotMenu from '../Vulns/DotMenu'
import TriageModal from '../Vulns/TriageModal'
import VulnDetail from './VulnDetail'
import ActionButton from '../../components/ActionButton'
import ConfirmDialog from '../../components/ConfirmDialog'

const PAGE_SIZES = [30, 60, 100]
const SEV_ORDER = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN']

const fmtDate = (iso) => {
  if (!iso) return '—'
  try {
    const d = new Date(iso)
    if (Number.isNaN(d.getTime())) return iso
    return d.toLocaleString()
  } catch { return iso }
}

const sevSummary = (scan) => {
  if (scan?.counts) {
    return {
      CRITICAL: scan.counts.critical || 0,
      HIGH:     scan.counts.high     || 0,
      MEDIUM:   scan.counts.medium   || 0,
      LOW:      scan.counts.low      || 0,
      UNKNOWN:  scan.counts.unknown  || 0,
      ALL:      scan.counts.total    || 0,
    }
  }
  return summarizeSeverities(scan?.vulnerabilities || [])
}

function SevPill({ sev, count }) {
  const color = SEV_COLORS[sev] || SEV_COLORS.UNKNOWN
  const bg = SEV_BG[sev] || SEV_BG.UNKNOWN
  return (
    <span
      title={sev}
      style={{
        fontFamily:'var(--mono)', fontSize:11, fontWeight:700,
        padding:'2px 8px', borderRadius:6,
        background: count > 0 ? bg : 'var(--bg)',
        color: count > 0 ? color : 'var(--dim)',
        border: `1px solid ${count > 0 ? color+'33' : 'var(--border)'}`,
        minWidth: 30, display:'inline-flex', justifyContent:'center',
      }}
    >{count}</span>
  )
}

const PKG_PAGE_SIZE = 40
const SEV_RANK = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, UNKNOWN: 4 }

const cvssOf = (v) => (typeof v?.cvss === 'number' ? v.cvss : 0)
const vulnTriageId = (v) => v.cve || v.id || ''

function ImageVulnView({ scanId, projectUuid, projectId, store, onBack }) {
  const [scan, setScan] = useState(null)
  const [loadErr, setLoadErr] = useState(null)
  const [pkgQ, setPkgQ] = useState('')
  const [cveQ, setCveQ] = useState('')
  const [blockingOnly, setBlockingOnly] = useState(false)
  const [open, setOpen] = useState(new Set())
  const [page, setPage] = useState(1)
  const [selected, setSelected] = useState(null)
  const [triageModal, setTriageModal] = useState(null)
  const [localTriaged, setLocalTriaged] = useState([])
  const [triageErr, setTriageErr] = useState(null)

  const triaged = store?.triageByProject?.[projectId] || localTriaged
  const storeRef = useRef(store)
  storeRef.current = store
  const projectIdRef = useRef(projectId)
  projectIdRef.current = projectId
  const setTriaged = useCallback((updater) => {
    if (typeof updater === 'function') {
      setLocalTriaged(prev => updater(storeRef.current?.triageByProject?.[projectIdRef.current] || prev))
    } else {
      setLocalTriaged(updater)
    }
  }, [])

  useEffect(() => {
    if (!projectUuid) return
    let cancelled = false
    fetchTriage(projectUuid).then(entries => {
      if (cancelled) return
      setTriaged(entries || [])
      if (store?.syncTriageForProject && projectId) store.syncTriageForProject(projectId, entries || [])
    }).catch(() => {})
    return () => { cancelled = true }
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [projectUuid])

  const triagedMap = useMemo(() => {
    const m = {}
    triaged.forEach(e => {
      const key = `${(e.vulnId || '').toUpperCase()}::${e.pkg}@${e.ver}`
      m[key] = e
    })
    return m
  }, [triaged])

  const getTriageEntry = (v, pkgName, pkgVer) => {
    const id   = vulnTriageId(v)
    const cve  = v?.cve || ''
    const pkgKey = `${pkgName}@${pkgVer}`
    return triagedMap[`${id?.toUpperCase()}::${pkgKey}`]
        || triagedMap[`${cve?.toUpperCase()}::${pkgKey}`]
        || null
  }

  const handleSaveTriage = useCallback(async ({ vulnId, note, action, expires }) => {
    const pkg = triageModal?.pkg
    const ver = triageModal?.ver
    const entry = { vulnId, note, action, expires, author: 'me', pkg, ver }
    try {
      await addTriage(projectUuid, entry)
      setTriaged(prev => {
        const filtered = prev.filter(e => !(e.vulnId?.toUpperCase() === vulnId?.toUpperCase() && e.pkg === pkg && e.ver === ver))
        const next = [...filtered, entry]
        if (store?.syncTriageForProject && projectId) store.syncTriageForProject(projectId, next)
        return next
      })
    } catch (e) {
      setTriageErr(e.message)
    }
    setTriageModal(null)
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [projectUuid, triageModal, projectId])

  const handleRemoveTriage = useCallback(async ({ vulnId, pkg, ver }) => {
    try {
      await removeTriage(projectUuid, vulnId, pkg, ver)
      setTriaged(prev => {
        const next = prev.filter(e => !(e.vulnId?.toUpperCase() === vulnId?.toUpperCase() && e.pkg === pkg && e.ver === ver))
        if (store?.syncTriageForProject && projectId) store.syncTriageForProject(projectId, next)
        return next
      })
    } catch (e) {
      setTriageErr(e.message)
    }
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [projectUuid, projectId])

  useEffect(() => {
    let cancelled = false
    const ctrl = new AbortController()
    setScan(null); setLoadErr(null)
    getImageScan(scanId, ctrl.signal)
      .then(s => { if (!cancelled) setScan(s) })
      .catch(e => { if (!cancelled && e.name !== 'AbortError') setLoadErr(e.message || 'load failed') })
    return () => { cancelled = true; ctrl.abort() }
  }, [scanId])

  const packages = useMemo(() => {
    if (!scan) return []
    const map = new Map()
    for (const v of (scan.vulnerabilities || [])) {
      const name = v.pkgName || '—'
      const ver  = v.pkgVersion || ''
      const key  = `${name}@${ver}`
      let p = map.get(key)
      if (!p) {
        p = { pkg: name, ver, vulns: [], topSev: 'UNKNOWN', purl: v.purl || '', pkgType: v.pkgType || '' }
        map.set(key, p)
      }
      p.vulns.push(v)
      if ((SEV_RANK[v.severity] ?? 99) < (SEV_RANK[p.topSev] ?? 99)) p.topSev = v.severity
    }
    for (const p of map.values()) {
      p.vulns.sort((a, b) => cvssOf(b) - cvssOf(a))
    }
    return [...map.values()].sort((a, b) => {
      const am = Math.max(0, ...a.vulns.map(cvssOf))
      const bm = Math.max(0, ...b.vulns.map(cvssOf))
      if (bm !== am) return bm - am
      const ra = SEV_RANK[a.topSev] ?? 99
      const rb = SEV_RANK[b.topSev] ?? 99
      if (ra !== rb) return ra - rb
      return a.pkg.localeCompare(b.pkg)
    })
  }, [scan])

  const filtered = useMemo(() => {
    const pq = pkgQ.trim().toLowerCase()
    const cq = cveQ.trim().toLowerCase()
    return packages.filter(p => {
      if (blockingOnly && !p.vulns.some(v => v.gate === 'block')) return false
      if (pq && !p.pkg.toLowerCase().includes(pq)) return false
      if (!cq) return true
      return p.vulns.some(v =>
        (v.cve || '').toLowerCase().includes(cq) ||
        (v.id  || '').toLowerCase().includes(cq) ||
        (v.summary || '').toLowerCase().includes(cq) ||
        (v.pkgName || '').toLowerCase().includes(cq)
      )
    })
  }, [packages, pkgQ, cveQ, blockingOnly])

  // The number that decides whether a build ships — worth its own counter
  // instead of making people add up severity pills.
  const blockingCount = useMemo(
    () => (scan?.vulnerabilities || []).filter(v => v.gate === 'block').length,
    [scan],
  )

  useEffect(() => { setPage(1); setOpen(new Set()) }, [pkgQ, cveQ, blockingOnly])

  const { pageItems, pageCount, page: safePage, total } = paginate(filtered, page, PKG_PAGE_SIZE)
  const toggle = (k) => setOpen(prev => { const s = new Set(prev); s.has(k) ? s.delete(k) : s.add(k); return s })

  if (loadErr) {
    return (
      <div>
        <button className="back-btn" onClick={onBack}>← All images</button>
        <div style={{padding:'40px',textAlign:'center',color:'var(--crit)'}}>Failed to load scan: {loadErr}</div>
      </div>
    )
  }
  if (!scan) {
    return (
      <div>
        <button className="back-btn" onClick={onBack}>← All images</button>
        <div style={{padding:'40px',textAlign:'center',color:'var(--dim)'}}>Loading…</div>
      </div>
    )
  }

  if (selected) {
    const te = getTriageEntry(selected, selected.pkgName || '', selected.pkgVersion || '')
    return (
      <VulnDetail
        vuln={selected}
        image={scan.image}
        scanner={scan.scanner}
        onBack={() => setSelected(null)}
        triageEntry={te}
        onTriage={projectUuid ? (v) => setTriageModal({ vuln: v, pkg: v.pkgName || '', ver: v.pkgVersion || '' }) : null}
        onUntriage={projectUuid ? (v) => handleRemoveTriage({ vulnId: vulnTriageId(v), pkg: v.pkgName || '', ver: v.pkgVersion || '' }) : null}
      />
    )
  }

  const summary = sevSummary(scan)
  const totalCves = (scan.vulnerabilities || []).length

  return (
    <div>
      <button className="back-btn" onClick={onBack}>← All images</button>

      <div style={{display:'flex',gap:8,marginBottom:16,flexWrap:'wrap',alignItems:'center'}}>
        <div style={{padding:'8px 14px',borderRadius:'var(--r)',background:'var(--white)',border:'1px solid var(--border)'}}>
          <div style={{fontSize:14,fontWeight:800}}>{scan.image || '—'}</div>
          <div style={{fontSize:10,color:'var(--dim)',marginTop:2}}>
            {scan.scanner ? `${scan.scanner} · ` : ''}uploaded {fmtDate(scan.uploadedAt)}
          </div>
        </div>
        {SEV_ORDER.map(s => (
          <div key={s} style={{padding:'8px 12px',borderRadius:'var(--r)',background:`${SEV_COLORS[s]}10`,border:`1px solid ${SEV_COLORS[s]}33`,display:'flex',alignItems:'center',gap:8}}>
            <span style={{fontSize:18,fontWeight:900,fontFamily:'var(--mono)',color:SEV_COLORS[s]}}>{summary[s] || 0}</span>
            <div style={{fontSize:10,fontWeight:700,color:SEV_COLORS[s],textTransform:'uppercase',letterSpacing:'.07em'}}>{s.toLowerCase()}</div>
          </div>
        ))}
        <div style={{padding:'8px 12px',borderRadius:'var(--r)',background:'var(--bg)',border:'1px solid var(--border)',display:'flex',alignItems:'center',gap:8}}>
          <span style={{fontSize:18,fontWeight:900,fontFamily:'var(--mono)'}}>{summary.ALL}</span>
          <div style={{fontSize:10,fontWeight:700,color:'var(--dim)',textTransform:'uppercase'}}>ALL</div>
        </div>
        <div title="Findings that fail the project quality gate"
          style={{padding:'8px 12px',borderRadius:'var(--r)',background:blockingCount?'rgba(224,40,74,.07)':'var(--bg)',border:`1px solid ${blockingCount?'rgba(224,40,74,.25)':'var(--border)'}`,display:'flex',alignItems:'center',gap:8}}>
          <span style={{fontSize:18,fontWeight:900,fontFamily:'var(--mono)',color:blockingCount?'var(--crit)':'var(--dim)'}}>{blockingCount}</span>
          <div style={{fontSize:10,fontWeight:700,color:blockingCount?'var(--crit)':'var(--dim)',textTransform:'uppercase',letterSpacing:'.07em'}}>blocking</div>
        </div>
      </div>

      {triageErr && <div style={{ marginBottom: 12, padding: '8px 12px', borderRadius: 8, background: 'rgba(224,40,74,.08)', border: '1px solid rgba(224,40,74,.2)', fontSize: 12, color: 'var(--crit)', display: 'flex', justifyContent: 'space-between' }}>{triageErr}<button onClick={() => setTriageErr(null)} style={{ border: 'none', background: 'none', cursor: 'pointer', color: 'var(--crit)', fontSize: 14 }}>✕</button></div>}

      <div style={{display:'flex',gap:8,marginBottom:12,flexWrap:'wrap'}}>
        <div style={{position:'relative',flex:'1 1 200px'}}>
          <span style={{position:'absolute',left:10,top:'50%',transform:'translateY(-50%)',fontSize:11,color:'var(--dim)',pointerEvents:'none',fontWeight:600}}>PKG</span>
          <input type="text" value={pkgQ} onChange={e=>setPkgQ(e.target.value)} placeholder="Search package..."
            style={{width:'100%',height:34,padding:'0 12px 0 40px',border:'1px solid var(--border)',borderRadius:8,fontFamily:'var(--sans)',fontSize:12,color:'var(--text)',background:'var(--white)',outline:'none'}}/>
          {pkgQ && <button onClick={()=>setPkgQ('')} style={{position:'absolute',right:8,top:'50%',transform:'translateY(-50%)',border:'none',background:'none',cursor:'pointer',fontSize:13,color:'var(--dim)',lineHeight:1}}>✕</button>}
        </div>
        <div style={{position:'relative',flex:'1 1 200px'}}>
          <span style={{position:'absolute',left:10,top:'50%',transform:'translateY(-50%)',fontSize:11,color:'var(--dim)',pointerEvents:'none',fontWeight:600}}>CVE</span>
          <input type="text" value={cveQ} onChange={e=>setCveQ(e.target.value)} placeholder="Search CVE ID or keyword..."
            style={{width:'100%',height:34,padding:'0 12px 0 44px',border:'1px solid var(--border)',borderRadius:8,fontFamily:'var(--sans)',fontSize:12,color:'var(--text)',background:'var(--white)',outline:'none'}}/>
          {cveQ && <button onClick={()=>setCveQ('')} style={{position:'absolute',right:8,top:'50%',transform:'translateY(-50%)',border:'none',background:'none',cursor:'pointer',fontSize:13,color:'var(--dim)',lineHeight:1}}>✕</button>}
        </div>
        <button
          onClick={() => setBlockingOnly(v => !v)}
          title="Show only packages with findings that fail the quality gate"
          style={{height:34,padding:'0 12px',borderRadius:8,fontSize:12,fontWeight:600,cursor:'pointer',whiteSpace:'nowrap',
            border:`1px solid ${blockingOnly?'var(--crit)':'var(--border)'}`,
            background:blockingOnly?'rgba(224,40,74,.07)':'var(--white)',
            color:blockingOnly?'var(--crit)':'var(--sub)'}}
        >Blocking only{blockingCount ? ` (${blockingCount})` : ''}</button>
      </div>

      <div style={{fontSize:12,color:'var(--sub)',marginBottom:14,display:'flex',alignItems:'center',gap:8}}>
        <b style={{color:'var(--text)'}}>{totalCves}</b> vulnerabilities in <b style={{color:'var(--text)'}}>{packages.length}</b> packages — sorted by CVSS ↓
        {(pkgQ || cveQ) && <span style={{color:'var(--accent)',fontSize:11}}>(filtered: {filtered.length} pkgs)</span>}
      </div>

      {pageItems.length === 0 && (
        <div style={{padding:'40px',textAlign:'center',fontSize:12,color:'var(--dim)'}}>
          {totalCves === 0 ? '✓ No vulnerabilities in this scan' : 'No packages match your search'}
        </div>
      )}

      {pageItems.map(pkg => {
        const pkgKey = `${pkg.pkg}@${pkg.ver}`
        const isOpen = open.has(pkgKey) || !!cveQ.trim()
        const cq = cveQ.trim().toLowerCase()
        const vulns = !cq ? pkg.vulns : pkg.vulns.filter(v =>
          (v.cve || '').toLowerCase().includes(cq) ||
          (v.id  || '').toLowerCase().includes(cq) ||
          (v.summary || '').toLowerCase().includes(cq)
        )
        const total = pkg.vulns.length
        const top = pkg.topSev
        const isDeb = (pkg.purl?.startsWith('pkg:deb/') || pkg.pkgType === 'deb') && pkg.pkgType !== 'library'
        return (
          <div key={pkgKey} style={{background:'var(--white)',border:'1px solid var(--border)',borderRadius:11,overflow:'hidden',marginBottom:10}}>
            <div style={{display:'flex',alignItems:'center',gap:10,padding:'12px 16px',cursor:'pointer',transition:'background .12s',userSelect:'none'}}
              onClick={()=>toggle(pkgKey)}
              onMouseEnter={e=>e.currentTarget.style.background='var(--hover)'}
              onMouseLeave={e=>e.currentTarget.style.background=''}>
              <div style={{width:4,borderRadius:2,alignSelf:'stretch',flexShrink:0,background:COL[top] || 'var(--dim)'}}/>
              <div style={{flex:1,display:'flex',alignItems:'center',gap:8,minWidth:0,flexWrap:'wrap'}}>
                <span style={{fontSize:15,fontWeight:800,letterSpacing:'-.3px'}}>{pkg.pkg}</span>
                {pkg.ver && <span style={{fontFamily:'var(--mono)',fontSize:12,color:'var(--sub)'}}>{pkg.ver}</span>}
                {isDeb && (
                  <span style={{
                    fontSize: 9, fontWeight: 700,
                    padding: '1px 6px', borderRadius: 3,
                    background: 'rgba(0,120,200,.08)', color: '#0078c8',
                    border: '1px solid rgba(0,120,200,.25)',
                    letterSpacing: '.02em', flexShrink: 0,
                  }}>Deb</span>
                )}
              </div>
              <div style={{display:'flex',alignItems:'center',gap:6,flexShrink:0}}>
                <span style={{fontSize:11,fontWeight:700,padding:'3px 9px',borderRadius:6,background:BG[top] || BG.UNKNOWN,color:COL[top] || COL.UNKNOWN,border:`1px solid color-mix(in srgb, ${COL[top] || COL.UNKNOWN} 20%, transparent)`}}>
                  {total} CVE{total !== 1 ? 's' : ''}
                </span>
                <span style={{fontSize:12,color:'var(--dim)',transition:'transform .2s',display:'inline-block',transform:isOpen?'rotate(180deg)':'none'}}>▼</span>
              </div>
            </div>

            {isOpen && (
              <div style={{borderTop:'1px solid var(--border)'}}>
                {vulns.length === 0 && (
                  <div style={{padding:'12px 16px',fontSize:12,color:'var(--dim)'}}>No CVEs in this package match the filter.</div>
                )}
                {vulns.map((v, vi) => {
                  const sev = v.severity || 'UNKNOWN'
                  const id = v.cve || v.id || '—'
                  const score = typeof v.cvss === 'number' ? v.cvss : null
                  const hasFix = Array.isArray(v.fixed) && v.fixed.length > 0
                  const te = getTriageEntry(v, pkg.pkg, pkg.ver)
                  return (
                    <div key={`${id}-${vi}`}
                      className={te ? 'vuln-cve-row--triaged' : ''}
                      onClick={e => { e.stopPropagation(); setSelected(v) }}
                      onMouseEnter={e => e.currentTarget.style.background = 'var(--hover)'}
                      onMouseLeave={e => e.currentTarget.style.background = ''}
                      style={{display:'flex',alignItems:'center',gap:10,padding:'10px 16px',borderBottom:vi<vulns.length-1?'1px solid var(--border)':'none',cursor:'pointer',transition:'background .1s'}}>
                      <div style={{width:3,borderRadius:2,alignSelf:'stretch',flexShrink:0,background:COL[sev] || 'var(--dim)'}}/>
                      <div style={{display:'flex',alignItems:'center',gap:5,minWidth:220}}>
                        <span style={{fontFamily:'var(--mono)',fontSize:11,fontWeight:700,color:'var(--accent)'}}>{id}</span>
                        <span title={hasFix ? `Fix: ${v.fixed.join(', ')}` : 'No fix available'}
                          style={{width:7,height:7,borderRadius:'50%',flexShrink:0,display:'inline-block',background:hasFix?'var(--safe)':'rgba(224,40,74,.35)',boxShadow:hasFix?'0 0 0 2px rgba(10,158,126,.15)':'0 0 0 2px rgba(224,40,74,.1)'}}/>
                      </div>
                      <div style={{flex:1,fontSize:11,color:'var(--sub)',overflow:'hidden',textOverflow:'ellipsis',whiteSpace:'nowrap',minWidth:0}} />
                      <div style={{display:'flex',alignItems:'center',gap:6,flexShrink:0}}>
                        {v.gate === 'block' && <span title={v.policyWhy || 'Fails the quality gate'} style={{fontSize:9,fontWeight:700,padding:'2px 6px',borderRadius:4,background:'rgba(224,40,74,.1)',color:'var(--crit)',border:'1px solid rgba(224,40,74,.25)',letterSpacing:'.03em'}}>BLOCKS</span>}
                        {v.suppressed && <span title={v.policyWhy || 'Suppressed by triage'} style={{fontSize:9,fontWeight:700,padding:'2px 6px',borderRadius:4,background:'rgba(100,100,100,.1)',color:'var(--dim)',border:'1px solid rgba(100,100,100,.2)'}}>SUPPRESSED</span>}
                        {te?.action === 'fp' && <span className="chip chip-fp" style={{ fontSize: 9, padding: '2px 6px' }}>FP</span>}
                        {te?.action === 'ignore' && <span className="chip chip-ign" style={{ fontSize: 9, padding: '2px 6px' }}>IGN{te.expires ? ` · ${te.expires}` : ''}</span>}
                        {v.inKev && <span style={{fontSize:9,fontWeight:700,padding:'2px 6px',borderRadius:4,background:'rgba(208,64,96,.1)',color:'var(--crit)',border:'1px solid rgba(208,64,96,.3)'}}>KEV</span>}
                        <span style={{fontFamily:'var(--mono)',fontSize:10,fontWeight:700,padding:'2px 8px',borderRadius:5,background:score!=null?(BG[sev]||'var(--card)'):'var(--card)',border:`1px solid ${score!=null?(COL[sev]||'var(--border)')+'33':'var(--border)'}`,color:score!=null?(COL[sev]||'var(--text)'):'var(--dim)'}}>
                          {score != null ? score.toFixed(1) : '—'}
                        </span>
                        <span style={{fontSize:10,fontWeight:700,padding:'2px 8px',borderRadius:4,background:BG[sev]||BG.UNKNOWN,color:COL[sev]||COL.UNKNOWN,whiteSpace:'nowrap'}}>{sev}</span>
                        {projectUuid && (
                          <DotMenu items={[
                            { label: 'Mark as false positive', onClick: () => setTriageModal({ vuln: v, pkg: pkg.pkg, ver: pkg.ver }) },
                            { label: 'Temporary ignore',       onClick: () => setTriageModal({ vuln: v, pkg: pkg.pkg, ver: pkg.ver }) },
                            ...(te ? [{ label: 'Remove triage', danger: true, dividerBefore: true, onClick: () => handleRemoveTriage({ vulnId: vulnTriageId(v), pkg: pkg.pkg, ver: pkg.ver }) }] : []),
                          ]} />
                        )}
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
        page={safePage}
        pageCount={pageCount}
        total={total}
        pageSize={PKG_PAGE_SIZE}
        onChange={(n)=>{ setPage(n); setOpen(new Set()) }}
      />

      {triageModal && (
        <TriageModal
          vuln={{ ...triageModal.vuln, id: vulnTriageId(triageModal.vuln) }}
          pkg={{ pkg: triageModal.pkg, ver: triageModal.ver }}
          onClose={() => setTriageModal(null)}
          onSave={handleSaveTriage}
        />
      )}
    </div>
  )
}

export default function ImagesTab({ projectUuid, projectId, branch, store, auth }) {
  const [scans, setScans] = useState([])
  const [loadErr, setLoadErr] = useState(null)
  const [loading, setLoading] = useState(false)
  const [openId, setOpenId] = useState(null)
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(30)
  const [err, setErr] = useState(null)
  const [busy, setBusy] = useState(false)
  const [deleteTarget, setDeleteTarget] = useState(null)
  const [deleteBusy, setDeleteBusy] = useState(false)
  const [latest, setLatest] = useState(null)
  const [localTriaged, setLocalTriaged] = useState([])
  const fileRef = useRef(null)

  const triaged = store?.triageByProject?.[projectId] || localTriaged

  const reload = async (signal) => {
    if (!projectUuid) { setScans([]); return }
    setLoading(true); setLoadErr(null)
    try {
		const list = await listImageScans(projectUuid, { signal, branch })
      setScans(list)
    } catch (e) {
      if (e.name !== 'AbortError') setLoadErr(e.message || 'load failed')
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    const ctrl = new AbortController()
    setOpenId(null); setPage(1)
    reload(ctrl.signal)
    return () => ctrl.abort()
  // eslint-disable-next-line react-hooks/exhaustive-deps
	}, [projectUuid, branch])

  useEffect(() => {
    if (!projectUuid) { setLocalTriaged([]); return }
    let cancelled = false
    fetchTriage(projectUuid).then(entries => {
      if (cancelled) return
      setLocalTriaged(entries || [])
      if (store?.syncTriageForProject && projectId) store.syncTriageForProject(projectId, entries || [])
    }).catch(() => {})
    return () => { cancelled = true }
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [projectUuid])

  const latestId = scans[0]?.id || null
  useEffect(() => {
    if (!latestId) { setLatest(null); return }
    const ctrl = new AbortController()
    getImageScan(latestId, ctrl.signal).then(setLatest).catch(() => {})
    return () => ctrl.abort()
  }, [latestId])

  const triagedKeys = useMemo(() => {
    const m = {}
    ;(triaged || []).forEach(e => { m[`${(e.vulnId || '').toUpperCase()}::${e.pkg}@${e.ver}`] = true })
    return m
  }, [triaged])

  const stats = useMemo(() => {
    const lastSummary = scans[0] ? sevSummary(scans[0]) : null
    const lastVulns = lastSummary ? lastSummary.ALL : 0
    const vulns = latest?.vulnerabilities || []
    const pocCount = vulns.reduce((n, v) => n + ((v.pocs?.length || 0) > 0 ? 1 : 0), 0)
    const isTriaged = (v) => {
      const pkgKey = `${v.pkgName || ''}@${v.pkgVersion || ''}`
      return !!(triagedKeys[`${(v.cve || v.id || '').toUpperCase()}::${pkgKey}`]
             || triagedKeys[`${(v.cve || '').toUpperCase()}::${pkgKey}`])
    }
    const openUntriaged = vulns.length
      ? vulns.reduce((n, v) => n + (isTriaged(v) ? 0 : 1), 0)
      : lastVulns
    return { images: scans.length, lastVulns, poc: pocCount, open: openUntriaged }
  }, [scans, latest, triagedKeys])

  const handleFile = async (e) => {
    const files = Array.from(e.target.files || [])
    e.target.value = ''
    if (!files.length || !projectUuid) return
    setErr(null); setBusy(true)
    try {
      for (const file of files) {
        const text = await file.text()
        const parsed = parseImageReport(text)
        if (!parsed) {
          setErr(`Cannot parse ${file.name}: not a recognized scanner report`)
          continue
        }
        if (!parsed.image) parsed.image = file.name.replace(/\.json$/i, '')
		await uploadImageScan(projectUuid, {
		  image: parsed.image,
          scanner: parsed.scanner,
          scannedAt: parsed.scannedAt,
          vulnerabilities: parsed.vulnerabilities,
		}, undefined, branch)
      }
      await reload()
    } catch (e2) {
      setErr(`Import failed: ${e2.message || e2}`)
    } finally {
      setBusy(false)
    }
  }

  const onDelete = async () => {
    if (!deleteTarget) return
    setDeleteBusy(true)
    try {
      await deleteImageScan(deleteTarget.id)
      setScans(prev => prev.filter(s => s.id !== deleteTarget.id))
      setDeleteTarget(null)
    } catch (e) {
      setErr(`Delete failed: ${e.message || e}`)
    } finally {
      setDeleteBusy(false)
    }
  }

  if (openId) {
    return <ImageVulnView
      scanId={openId}
      projectUuid={projectUuid}
      projectId={projectId}
      store={store}
      onBack={() => { setOpenId(null); reload() }}
    />
  }

  const { pageItems, pageCount, page: safePage, total } = paginate(scans, page, pageSize)

  const cards = [
    { label: 'Images',              value: stats.images,    color: 'var(--accent)', sub: stats.images === 1 ? 'scanned image' : 'scanned images' },
    { label: 'Vulns · last scan',   value: stats.lastVulns, color: 'var(--crit)',   sub: 'in most recent scan' },
    { label: 'Public PoC · last',   value: stats.poc,       color: 'var(--high)',   sub: 'vulns with a known PoC' },
    { label: 'Open · untriaged',    value: stats.open,      color: 'var(--med)',    sub: 'not yet triaged' },
  ]

  return (
    <div>
      <div style={{display:'grid',gridTemplateColumns:'repeat(4,1fr)',gap:8,marginBottom:10}}>
        {cards.map(c => (
          <div key={c.label} className="stat-card" style={{padding:'8px 10px'}}>
            <div className="stat-card__top" style={{background:c.color}}/>
            <div className="stat-card__glow" style={{background:c.color,width:40,height:40,top:-10,right:-10}}/>
            <div className="stat-card__label" style={{fontSize:9,marginBottom:4}}>{c.label}</div>
            <div className="stat-card__num" style={{color:c.color,fontSize:20,letterSpacing:'-1px',marginBottom:2}}>{c.value}</div>
            <div className="stat-card__sub" style={{fontSize:9}}>{c.sub}</div>
          </div>
        ))}
      </div>

      <div style={{display:'flex',gap:8,alignItems:'center',justifyContent:'flex-end',marginBottom:14,flexWrap:'wrap'}}>
        {err && <span style={{fontSize:11,color:'var(--crit)'}}>{err}</span>}
        {loadErr && <span style={{fontSize:11,color:'var(--crit)'}}>{loadErr}</span>}
        <input ref={fileRef} type="file" accept=".json,application/json" multiple style={{display:'none'}} onChange={handleFile}/>
        <ActionButton className="btn btn-accent" loading={busy} disabled={!projectUuid} onClick={() => fileRef.current?.click()}>↑ Import image scan</ActionButton>
      </div>

      {loading ? (
        <div style={{padding:'40px',textAlign:'center',fontSize:12,color:'var(--dim)'}}>Loading…</div>
      ) : scans.length === 0 ? (
        <div style={{padding:'60px',textAlign:'center',fontSize:12,color:'var(--dim)',background:'var(--white)',border:'1px solid var(--border)',borderRadius:'var(--r2)'}}>
          No image scans yet — click <b>↑ Import image scan</b> to upload Trivy / Grype JSON output
        </div>
      ) : (
        <div style={{background:'var(--white)',border:'1px solid var(--border)',borderRadius:'var(--r2)',overflow:'hidden'}}>
          <div style={{display:'grid',gridTemplateColumns:'1fr 180px repeat(5, 50px) 60px 32px',gap:10,padding:'8px 16px',background:'var(--bg)',borderBottom:'1px solid var(--border)',fontSize:9,fontWeight:700,color:'var(--dim)',textTransform:'uppercase',letterSpacing:'.09em',alignItems:'center'}}>
            <span>Image</span>
            <span>Uploaded</span>
            <span style={{textAlign:'center'}}>Crit</span>
            <span style={{textAlign:'center'}}>High</span>
            <span style={{textAlign:'center'}}>Med</span>
            <span style={{textAlign:'center'}}>Low</span>
            <span style={{textAlign:'center'}}>Unkn</span>
            <span style={{textAlign:'center'}}>All</span>
            <span/>
          </div>

          {pageItems.map((s, i) => {
            const sev = sevSummary(s)
            return (
              <div key={s.id}
                onClick={() => setOpenId(s.id)}
                style={{display:'grid',gridTemplateColumns:'1fr 180px repeat(5, 50px) 60px 32px',gap:10,padding:'12px 16px',borderBottom:i<pageItems.length-1?'1px solid var(--border)':'none',cursor:'pointer',alignItems:'center'}}
                onMouseEnter={e=>e.currentTarget.style.background='var(--bg)'}
                onMouseLeave={e=>e.currentTarget.style.background=''}
              >
                <div style={{minWidth:0}}>
                  <div style={{display:'flex',alignItems:'center',gap:8,minWidth:0}}>
                    <span style={{fontFamily:'var(--mono)',fontWeight:700,fontSize:13,overflow:'hidden',textOverflow:'ellipsis',whiteSpace:'nowrap'}}>{s.image || '—'}</span>
                    {s.gate === 'block' && (
                      <span title={`${s.blockingVulns || 0} finding(s) fail the quality gate`} style={{flexShrink:0,fontSize:9,fontWeight:700,padding:'2px 6px',borderRadius:4,background:'rgba(224,40,74,.1)',color:'var(--crit)',border:'1px solid rgba(224,40,74,.25)',letterSpacing:'.05em'}}>BLOCKED</span>
                    )}
                  </div>
                  <div style={{fontSize:10,color:'var(--dim)',marginTop:2}}>{s.scanner || 'unknown'}</div>
                </div>
                <span style={{fontSize:11,color:'var(--sub)'}}>{fmtDate(s.uploadedAt)}</span>
                {SEV_ORDER.map(k => (
                  <span key={k} style={{justifySelf:'center'}}>
                    <SevPill sev={k} count={sev[k] || 0}/>
                  </span>
                ))}
                <span style={{justifySelf:'center',fontFamily:'var(--mono)',fontWeight:800,fontSize:12}}>{sev.ALL}</span>
                <button
                  onClick={(e) => { e.stopPropagation(); setDeleteTarget(s) }}
                  title="Delete image scan"
                  style={{background:'transparent',border:'none',cursor:'pointer',color:'var(--dim)',fontSize:14}}
                  onMouseEnter={e=>e.currentTarget.style.color='var(--crit)'}
                  onMouseLeave={e=>e.currentTarget.style.color='var(--dim)'}
                >✕</button>
              </div>
            )
          })}
        </div>
      )}

      <div style={{marginTop:10,display:'flex',alignItems:'center',gap:10,flexWrap:'wrap'}}>
        <select value={pageSize} onChange={e => { setPageSize(Number(e.target.value)); setPage(1) }} style={{padding:'7px 10px',border:'1px solid var(--border)',borderRadius:'var(--r)',background:'var(--white)',fontSize:12}}>
          {PAGE_SIZES.map(n => <option key={n} value={n}>{n} / page</option>)}
        </select>
        <div style={{flex:1,display:'flex',justifyContent:'center'}}>
          <Pagination page={safePage} pageCount={pageCount} onChange={setPage} total={total} pageSize={pageSize}/>
        </div>
        <span style={{fontSize:11,color:'var(--dim)'}}>{total} image{total===1?'':'s'}</span>
      </div>
    </div>
  )
}
