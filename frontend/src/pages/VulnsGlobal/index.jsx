import { useMemo, useState, useEffect } from 'react'
import './_vulns.scss'

import {
  buildPkgs,
  cveId,
  getPkgRelLabel,
  normSev,
  SEV_COL,
} from './helpers'
import {
  CveMid,
  CvssDot,
  KevTag,
  PocTag,
  PkgMid,
  ProjectsBar,
  SevBadge,
} from './components'
import {
  buildFullyTriagedKeys,
  fmtFullDateTime,
  isFullyTriaged,
  matchesCve,
  matchesPackage,
  relBadgeMiniStyle,
  SEV_LABEL,
  sortCves,
  sortPackages,
} from './filters'
import Pagination, { paginate } from '../../components/Pagination'

const PAGE_SIZE = 40

export default function VulnsGlobal({ store }) {
  const projects = store?.projects || []
  const triageByProject = store?.triageByProject || {}
  const [mainTab, setMainTab] = useState(0)
  const [filter, setFilter] = useState('all')
  const [search, setSearch] = useState('')
  const [sortBy, setSortBy] = useState('cves')
  const [projectFilter, setProjectFilter] = useState('all')
  const [selPkgKey, setSelPkgKey] = useState(null)
  const [selCveId, setSelCveId] = useState(null)
  const [selCveKey, setSelCveKey] = useState(null)
  const [openCve, setOpenCve] = useState(null)
  const [pkgPage, setPkgPage] = useState(1)
  const [cvePage, setCvePage] = useState(1)
  useEffect(() => { setPkgPage(1); setCvePage(1) }, [search, filter, projectFilter, sortBy])

  const pkgs = useMemo(() => buildPkgs(projects), [projects])

  const projectOptions = useMemo(() => {
    const seen = new Map()
    projects.forEach(p => { if (!seen.has(p.id)) seen.set(p.id, p.name || p.id) })
    return Array.from(seen, ([id, name]) => ({ id, name }))
      .sort((a, b) => a.name.localeCompare(b.name))
  }, [projects])

  const fullyTriagedKeys = useMemo(
    () => buildFullyTriagedKeys(projects, triageByProject),
    [projects, triageByProject],
  )

  const allCves = useMemo(() => pkgs
    .flatMap(p => p.vulns
      .filter(v => !isFullyTriaged(v, p.pkg, p.ver, fullyTriagedKeys))
      .map(v => ({
        v,
        pkg: p.pkg,
        pkgVer: p.ver,
        occ: p.occurrences,
        uploadedAt: p.uploadedAt,
        projectName: p.projectName,
        sev: normSev(v),
        score: v?.cvss?.cvss3?.score ?? v?.cvss?.cvss4?.score ?? v?.cvss?.cvss2?.score ?? 0,
      }))), [pkgs, fullyTriagedKeys])

  const matchPkg = p => matchesPackage(p, { search, projectFilter, filter })


  const matchCve = item => matchesCve(item, { search, projectFilter, filter })


  const visPkgs = pkgs
    .filter(matchPkg)
    .map(p => {
      const open = p.vulns.filter(v => !isFullyTriaged(v, p.pkg, p.ver, fullyTriagedKeys))
      return open.length ? { ...p, vulns: open } : null
    })
    .filter(Boolean)
    .sort((a, b) => sortPackages(a, b, sortBy))

  const visCves = allCves
    .filter(matchCve)
    .slice()
    .sort((a, b) => sortCves(a, b, sortBy))

  const selPkg = selPkgKey ? pkgs.find(p => `${p.projectId}|${p.pkg}@${p.sys}@${p.ver}` === selPkgKey) : null
  const selCveItem = selCveId ? allCves.find(x => (cveId(x.v) || x.v?.id) === selCveId) : null

  const handleSelectPkg = p => {
    setSelPkgKey(`${p.projectId}|${p.pkg}@${p.sys}@${p.ver}`)
    setSelCveId(null); setSelCveKey(null)
    setOpenCve(null)
  }

  const handleSelectCve = (item, keepPkg = false) => {
    const id = cveId(item.v) || item.v?.id
    setSelCveId(id)
    setSelCveKey(id + '|' + (item.pkg || ''))
    if (!keepPkg) setSelPkgKey(null)
    setOpenCve(null)
  }

  const pbData = useMemo(() => {
    if (selPkg) {
      const map = {}
      selPkg.vulns.forEach(v => {
        const sev = normSev(v)
        selPkg.occurrences.forEach(o => {
          if (!map[o.proj]) map[o.proj] = { proj:o.proj, pkg:selPkg.pkg, ver:o.ver, sev:'U', cves:0 }
          map[o.proj].cves++
          const rank = { C:4, H:3, M:2, L:1, U:0 }
          if ((rank[sev] || 0) > (rank[map[o.proj].sev] || 0)) map[o.proj].sev = sev
        })
      })
      return { title: 'Projects containing this package', rows: Object.values(map) }
    }

    if (openCve && selPkgKey) {
      const p = pkgs.find(x => `${x.projectId}|${x.pkg}@${x.sys}@${x.ver}` === selPkgKey)
      const v = p?.vulns.find(x => (cveId(x) || x.id) === openCve)
      if (v) {
        return {
          title: `Projects containing ${openCve}`,
          rows: (p.occurrences || []).map(o => ({ proj:o.proj, pkg:p.pkg, ver:o.ver, sev:normSev(v) })),
        }
      }
    }

    if (selCveItem) {
      return {
        title: `Projects containing ${selCveId}`,
        rows: selCveItem.occ.map(o => ({ proj:o.proj, pkg:selCveItem.pkg, ver:o.ver, sev:selCveItem.sev })),
      }
    }

    return null
  }, [selPkg, openCve, selPkgKey, selCveItem, selCveId, pkgs])

  const FILTERS = [
    { k:'all', label:'All', cls:'--all' },
    { k:'C', label:'Critical', cls:'--c' },
    { k:'H', label:'High', cls:'--h' },
    { k:'M', label:'Medium', cls:'--m' },
    { k:'kev', label:'KEV', cls:'--kev' },
    { k:'poc', label:'With PoC', cls:'--poc' },
  ]

  const showMid = selPkg || selCveItem

  return (
    <div className="vg">
      <div className="vg__workspace">
        <div className="vg__left-top">
          <div className="vg-tabs">
            <button className={`vg-tab${mainTab===0 ? ' on' : ''}`} onClick={() => { setMainTab(0); setSelCveId(null); setSelCveKey(null) }}>
              Packages <span className="vg-tab-cnt">{visPkgs.length}</span>
            </button>
            <button className={`vg-tab${mainTab===1 ? ' on' : ''}`} onClick={() => { setMainTab(1); setSelPkgKey(null); setOpenCve(null) }}>
              CVEs <span className="vg-tab-cnt">{visCves.length}</span>
            </button>
          </div>

          <div className="vg-search">
            <span className="vg-search__icon">⌕</span>
            <input value={search} onChange={e => setSearch(e.target.value)} placeholder="Package, CVE ID, project..." />
          </div>

          <div className="vg-filters">
            <div className="vg-filter-group">
              {FILTERS.map(f => (
                <button key={f.k} className={`vg-fbtn vg-fbtn${f.cls}${filter===f.k ? ' on' : ''}`} onClick={() => setFilter(f.k)}>{f.label}</button>
              ))}
              {projectOptions.length > 1 && (
                <select
                  value={projectFilter}
                  onChange={e => setProjectFilter(e.target.value)}
                  className={`vg-project-select${projectFilter !== 'all' ? ' vg-project-select--active' : ''}`}
                >
                  <option value="all">All projects ({projectOptions.length})</option>
                  {projectOptions.map(p => (
                    <option key={p.id} value={p.id}>{p.name}</option>
                  ))}
                </select>
              )}
            </div>
            <div className="vg-sort">
              <span className="vg-sort__label">Sort</span>
              <button
                className={`vg-fbtn${sortBy==='cves' ? ' on' : ''}`}
                onClick={() => setSortBy('cves')}
                style={{ fontSize:11 }}
              >
                CVE count ↓
              </button>
              <button
                className={`vg-fbtn${sortBy==='date' ? ' on' : ''}`}
                onClick={() => setSortBy('date')}
                style={{ fontSize:11 }}
              >
                Date ↓
              </button>
            </div>
          </div>
        </div>

        <div className="vg__left-scroll" style={{ maxWidth:'100%' }}>
          {mainTab === 0 ? (
            visPkgs.length ? <>
            {paginate(visPkgs, pkgPage, PAGE_SIZE).pageItems.map((p, i) => {
              const key = `${p.projectId}|${p.pkg}@${p.sys}@${p.ver}`
              const col = SEV_COL[p.topSev]
              const rel = getPkgRelLabel(p)
              const total = Math.max(p.vulns.length, p.occurrences.reduce((n, o) => Math.max(n, o.vulnCount || 0), 0))
              const sevParts = ['C','H','M','L','U']
                .map(s => ({ s, n: p.vulns.filter(v => normSev(v) === s).length }))
                .filter(x => x.n > 0)

              return (
                <div key={key} className={`vg-pkg${selPkgKey===key ? ' on' : ''}`} style={{ animationDelay:`${i*.03}s` }} onClick={() => handleSelectPkg(p)}>
                  <div className="vg-pkg__bar" style={{ background:col }} />
                  <div className="vg-pkg__info">
                    <div style={{ display:'flex', alignItems:'center', gap:8, flexWrap:'wrap' }}>
                      <div className="vg-pkg__name">{p.pkg}</div>
                      <span style={relBadgeMiniStyle(rel)}>{rel.label}</span>
                      {p.uploadedAt && (
                        <span title={p.uploadedAt.toLocaleString()} className="vg-date-chip">
                          {fmtFullDateTime(p.uploadedAt)}
                        </span>
                      )}
                    </div>
                    <div style={{ fontSize:11, color:'var(--sub)', fontFamily:'var(--mono)', marginTop:1 }}>{p.ver}</div>
                    {p.projectName && (
                      <div style={{ marginTop:3 }}>
                        <span className="vg-project-chip">
                          {p.projectName}
                        </span>
                      </div>
                    )}
                  </div>
                  <div className="vg-pkg__right">
                    <div style={{
                      display:'flex',
                      alignItems:'center',
                      justifyContent:'flex-end',
                      gap:7,
                      flexWrap:'wrap',
                    }}>
                      {sevParts.map(({ s, n }) => (
                        <span key={s} style={{
                          fontFamily:'var(--mono)',
                          fontSize:10,
                          fontWeight:700,
                          color:SEV_COL[s],
                          border:`1px solid color-mix(in srgb, ${SEV_COL[s]} 35%, transparent)`,
                          background:`color-mix(in srgb, ${SEV_COL[s]} 10%, transparent)`,
                          borderRadius:4,
                          padding:'2px 6px',
                        }}>
                          {n} {SEV_LABEL[s]}
                        </span>
                      ))}
                      <div style={{ width:140, flexShrink:0 }} />
                      <span style={{
                        fontFamily:'var(--mono)',
                        fontSize:13,
                        fontWeight:800,
                        color:col,
                      }}>
                        {total} CVE
                      </span>
                    </div>
                  </div>
                </div>
              )
            })}
            <Pagination
              page={pkgPage}
              pageCount={Math.max(1, Math.ceil(visPkgs.length / PAGE_SIZE))}
              total={visPkgs.length}
              pageSize={PAGE_SIZE}
              onChange={setPkgPage}
            />
            </> : <div style={{ padding:'28px', textAlign:'center', fontSize:12, color:'var(--dim)' }}>No packages match</div>
          ) : (
            visCves.length ? <>
            {paginate(visCves, cvePage, PAGE_SIZE).pageItems.map((item, i) => {
              const vid = cveId(item.v) || item.v?.id
              const col = SEV_COL[item.sev]
              return (
                <div key={vid+i} className={`vg-cve${selCveKey===(vid + '|' + (item.pkg || '')) ? ' on' : ''}`} style={{ animationDelay:`${i*.025}s` }} onClick={() => handleSelectCve(item)}>
                  <div className="vg-cve__bar" style={{ background:col }} />
                  <div className="vg-cve__body">
                    <div style={{ display:'flex', alignItems:'center', gap:5, marginBottom:2, flexWrap:'wrap' }}>
                      <span className="vg-cve__id">{vid}</span>
                      <SevBadge sev={item.sev} />
                      {item.v?.inKev && <KevTag />}
                      {item.v?.pocs?.length > 0 && <PocTag />}
                    </div>
                    <div className="vg-cve__sum">{item.v?.summary}</div>
                    <div className="vg-cve__pkg">
                      {item.pkg}{item.pkgVer && <span className="vg-cve__pkgver">{item.pkgVer}</span>}
                      {item.projectName && (
                        <span className="vg-project-chip" style={{ marginLeft:8 }}>
                          {item.projectName}
                        </span>
                      )}
                      {item.uploadedAt && (
                        <span title={item.uploadedAt.toLocaleString()} className="vg-date-chip" style={{ marginLeft:6 }}>
                          {fmtFullDateTime(item.uploadedAt)}
                        </span>
                      )}
                    </div>
                  </div>
                  <div className="vg-cve__right">
                    <CvssDot score={item.score} size={36} />
                  </div>
                </div>
              )
            })}
            <Pagination
              page={cvePage}
              pageCount={Math.max(1, Math.ceil(visCves.length / PAGE_SIZE))}
              total={visCves.length}
              pageSize={PAGE_SIZE}
              onChange={setCvePage}
            />
            </> : <div style={{ padding:'28px', textAlign:'center', fontSize:12, color:'var(--dim)' }}>No CVEs match</div>
          )}
        </div>
      </div>

      {showMid && (
        <>
          <div onClick={() => { setSelPkgKey(null); setSelCveId(null); setSelCveKey(null); setOpenCve(null) }} className="vg-scrim" />
          <div className="vg-drawer">
            <div className="vg-drawer__top">
              <button onClick={() => { setSelPkgKey(null); setSelCveId(null); setSelCveKey(null); setOpenCve(null) }} className="vg-drawer__close">✕</button>
            </div>
            <div className="vg-drawer__body">
              {selCveItem
                ? <CveMid v={selCveItem.v} pkg={selCveItem.pkg} />
                : selPkg
                  ? <PkgMid pkg={selPkg} openCve={openCve} onToggleCve={vid => setOpenCve(prev => prev===vid ? null : vid)} onSelectCve={handleSelectCve} projects={projects} />
                  : null}
            </div>
            {pbData && <ProjectsBar title={pbData.title} rows={pbData.rows} />}
          </div>
        </>
      )}

    </div>
  )
}
