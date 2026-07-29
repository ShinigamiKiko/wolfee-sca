import { useMemo } from 'react'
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

  const agg = useMemo(() => {
    const a = { projects: scanned.length, cves: 0, C: 0, H: 0, M: 0, L: 0, poc: 0, tox: 0, blocked: 0 }
    for (const p of scanned) {
      a.cves += p.t || 0
      if (p.s) { a.C += p.s.C || 0; a.H += p.s.H || 0; a.M += p.s.M || 0; a.L += p.s.L || 0 }
      a.poc += cvesWithPoc(p)
      a.tox += toxicDependencies(p)
      if (p.gate === 'block') a.blocked++
    }
    return a
  }, [scanned])

  const cards = [
    { label: 'Total CVEs', num: agg.cves,     sub: 'across portfolio', color: 'var(--accent)' },
    { label: 'Critical',   num: agg.C,        sub: 'severity',        color: 'var(--crit)' },
    { label: 'High',       num: agg.H,        sub: 'severity',        color: 'var(--high)' },
    { label: 'Medium',     num: agg.M,        sub: 'severity',        color: 'var(--med)' },
    { label: 'Low',        num: agg.L,        sub: 'severity',        color: 'var(--low)' },
    { label: 'CVEs with PoC', num: agg.poc,   sub: 'vulnerabilities', color: 'var(--high)' },
    { label: 'Toxic deps', num: agg.tox,      sub: 'dependencies',    color: 'var(--crit)' },
    { label: 'Gate: block', num: agg.blocked, sub: 'projects failing', color: 'var(--crit)' },
  ]

  const exportCsv = () => {
    const header = ['Project', 'Version', 'Packages', 'Total CVEs', 'Critical', 'High', 'Medium', 'Low', 'CVEs with PoC', 'Toxic dependencies', 'Gate']
    const rows = scanned.map(p => [
      p.name || '', p.version || '', p.pkgs || 0, p.t || 0,
      p.s?.C || 0, p.s?.H || 0, p.s?.M || 0, p.s?.L || 0,
      cvesWithPoc(p), toxicDependencies(p), p.gate || '',
    ])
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
            {scanned.map(p => (
              <div
                key={p.id}
                className="reports-row reports-row--link"
                onClick={() => onOpen?.(p.id)}
                title={`Open ${p.name}`}
              >
                <span className="reports-name">
                  {p.name}{p.version ? <span className="reports-dim"> {p.version}</span> : null}
                </span>
                <span className="reports-dim">{p.pkgs || 0}</span>
                <span style={{ fontWeight: 700, color: p.t > 0 ? 'var(--crit)' : 'var(--safe)' }}>{p.t || 0}</span>
                <span style={{ color: 'var(--crit)' }}>{p.s?.C || 0}</span>
                <span style={{ color: 'var(--high)' }}>{p.s?.H || 0}</span>
                <span style={{ color: 'var(--med)' }}>{p.s?.M || 0}</span>
                <span style={{ color: 'var(--low)' }}>{p.s?.L || 0}</span>
                <span>
                  {p.gate === 'block'
                    ? <span className="reports-badge reports-badge--block">block</span>
                    : <span className="reports-dim">pass</span>}
                </span>
              </div>
            ))}
          </div>
        </>
      )}
    </div>
  )
}
