import { useEffect, useMemo, useState } from 'react'
import { fetchPortfolioQualityGate } from '../../lib/api'
import './_reports.scss'

const cvesWithPoc = project => {
  const ids = new Set()
  for (const pkg of project.scanResults || []) {
    for (const vuln of pkg.vulns || []) {
      if (!vuln?.pocs?.length) continue
      const id = vuln.cve || vuln.id || vuln.vulnId || vuln.uuid
      if (id) ids.add(id)
    }
  }
  return ids.size
}

const toxicDependencies = project => (
  (project.scanResults || []).filter(pkg => pkg.toxic?.found).length
)

export default function Reports({ store, onOpen }) {
  const projects = store.projects || []
  const scanned = useMemo(() => projects.filter(p => p.t != null), [projects])

  // The gate verdict is computed server-side over SBOM findings *and* container
  // reports. The local store only knows what the browser has loaded, so asking
  // the backend is both cheaper and the only way images are counted.
  const [portfolioGate, setPortfolioGate] = useState(null)
  useEffect(() => {
    const ctrl = new AbortController()
    fetchPortfolioQualityGate(ctrl.signal)
      .then(setPortfolioGate)
      .catch(() => {})
    return () => ctrl.abort()
  }, [])

  const gateByProject = useMemo(() => {
    const map = new Map()
    for (const row of portfolioGate?.projects || []) map.set(row.projectUuid, row)
    return map
  }, [portfolioGate])
  const gateOf = p => gateByProject.get(p._uuid)?.gate || p.gate
  // Per-row numbers follow the same rule as the totals.
  const rowOf = p => {
    const r = gateByProject.get(p._uuid)
    if (!r) return { pkgs: p.pkgs || 0, cves: p.t || 0, C: p.s?.C || 0, H: p.s?.H || 0, M: p.s?.M || 0, L: p.s?.L || 0, poc: cvesWithPoc(p), tox: toxicDependencies(p) }
    return {
      pkgs: r.packages || p.pkgs || 0,
      cves: (r.findingsTotal || 0) + (r.imageVulnsTotal || 0),
      C: r.critical || 0, H: r.high || 0, M: r.medium || 0, L: r.low || 0,
      poc: r.withPoc || 0, tox: r.toxicComponents || 0,
    }
  }

  // Prefer the server-side totals: they cover every project the user can see and
  // include container findings. The local store only knows what this browser has
  // already loaded, so it silently under-reports.
  const agg = useMemo(() => {
    const t = portfolioGate?.totals
    if (t) {
      return {
        projects: t.projects, cves: t.findingsTotal + (t.imageVulnsTotal || 0),
        C: t.critical, H: t.high, M: t.medium, L: t.low,
        poc: t.withPoc || 0, tox: t.toxicComponents || 0, blocked: t.blocked,
      }
    }
    const a = { projects: scanned.length, cves: 0, C: 0, H: 0, M: 0, L: 0, poc: 0, tox: 0, blocked: 0 }
    for (const p of scanned) {
      a.cves += p.t || 0
      if (p.s) { a.C += p.s.C || 0; a.H += p.s.H || 0; a.M += p.s.M || 0; a.L += p.s.L || 0 }
      a.poc += cvesWithPoc(p)
      a.tox += toxicDependencies(p)
      if (gateOf(p) === 'block') a.blocked++
    }
    return a
  }, [scanned, portfolioGate, gateByProject])

  const cards = [
    { label: 'Total CVEs', num: agg.cves,     sub: 'across portfolio', color: 'var(--accent)' },
    { label: 'Critical',   num: agg.C,        sub: 'severity',        color: 'var(--crit)' },
    { label: 'High',       num: agg.H,        sub: 'severity',        color: 'var(--high)' },
    { label: 'Medium',     num: agg.M,        sub: 'severity',        color: 'var(--med)' },
    { label: 'Low',        num: agg.L,        sub: 'severity',        color: 'var(--low)' },
    { label: 'CVEs with PoC', num: agg.poc,   sub: 'vulnerabilities', color: 'var(--high)' },
    { label: 'Toxic deps', num: agg.tox,      sub: 'dependencies',    color: 'var(--crit)' },
    { label: 'Gate: block', num: agg.blocked, sub: portfolioGate ? 'projects failing (SBOM + images)' : 'projects failing', color: 'var(--crit)' },
  ]

  const exportCsv = () => {
    const header = ['Project', 'Version', 'Packages', 'Total CVEs', 'Critical', 'High', 'Medium', 'Low', 'CVEs with PoC', 'Toxic dependencies', 'Gate']
    const rows = scanned.map(p => {
      const r = rowOf(p)
      return [p.name || '', p.version || '', r.pkgs, r.cves, r.C, r.H, r.M, r.L, r.poc, r.tox, gateOf(p) || '']
    })
    const esc = v => `"${String(v).replace(/"/g, '""')}"`
    const csv = [header, ...rows].map(r => r.map(esc).join(',')).join('\r\n')
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `wolfee-report-${new Date().toISOString().slice(0, 10)}.csv`
    document.body.appendChild(a)
    a.click()
    a.remove()
    URL.revokeObjectURL(url)
  }

  return (
    <div className="pg reports">
      <div className="reports-hero">
        <div>
          <h2 className="reports-title">Reports</h2>
          <div className="reports-sub">
            {scanned.length === 0
              ? 'No scanned projects yet'
              : `Portfolio summary across ${scanned.length} scanned project${scanned.length === 1 ? '' : 's'}`}
          </div>
        </div>
        <button className="btn btn-outline" onClick={exportCsv} disabled={scanned.length === 0}>
          ⭳ Export CSV
        </button>
      </div>

      {scanned.length === 0 ? (
        <div className="empty-state reports-empty">
          <strong>No data to report yet</strong>
          <span>Upload an SBOM to a project and it will appear here.</span>
        </div>
      ) : (
        <>
          <div className="dash-metrics reports-metrics">
            {cards.map(c => (
              <div key={c.label} className="metric-card" style={{ '--metric': c.color }}>
                <div className="metric-card__label">{c.label}</div>
                <div className="metric-card__num">{c.num}</div>
                <div className="metric-card__sub">{c.sub}</div>
              </div>
            ))}
          </div>

          <div className="proj-list reports-table">
            <div className="reports-row reports-row--head">
              <span>Project</span><span>Pkgs</span><span>CVEs</span>
              <span>C</span><span>H</span><span>M</span><span>L</span><span>Gate</span>
            </div>
            {scanned.map(p => { const r = rowOf(p); return (
              <div
                key={p.id}
                className="reports-row reports-row--link"
                onClick={() => onOpen?.(p.id)}
                title={`Open ${p.name}`}
              >
                <span className="reports-name">
                  {p.name}{p.version ? <span className="reports-dim"> {p.version}</span> : null}
                </span>
                <span className="reports-dim">{r.pkgs}</span>
                <span style={{ fontWeight: 700, color: r.cves > 0 ? 'var(--crit)' : 'var(--safe)' }}>{r.cves}</span>
                <span style={{ color: 'var(--crit)' }}>{r.C}</span>
                <span style={{ color: 'var(--high)' }}>{r.H}</span>
                <span style={{ color: 'var(--med)' }}>{r.M}</span>
                <span style={{ color: 'var(--low)' }}>{r.L}</span>
                <span>
                  {gateOf(p) === 'block'
                    ? <span className="reports-badge reports-badge--block">block</span>
                    : <span className="reports-dim">pass</span>}
                </span>
              </div>
            ) })}
          </div>
        </>
      )}
    </div>
  )
}
