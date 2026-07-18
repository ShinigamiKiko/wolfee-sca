import { useEffect, useMemo, useState } from 'react'
import { fetchTriage } from '../../lib/api'
import { computeRiskScore, aggregateRiskScore } from '../../lib/riskScore'

function RiskBadge({ score, size = 44 }) {
  if (!score) {
    return (
      <div className="risk-badge risk-badge--empty" style={{ '--risk-size': `${size}px`, fontSize: Math.floor(size * 0.4), fontWeight: 800 }}>—</div>
    )
  }
  const b = score.breakdown
  const tt = `Risk: ${score.score}\nCritical: ${b.critical} × 10\nHigh: ${b.high} × 5\nMedium: ${b.medium} × 3\nLow: ${b.low} × 1\nUnassigned: ${b.unassigned} × 5`
  const fontSize = score.score >= 1000 ? Math.floor(size * 0.28)
                 : score.score >= 100  ? Math.floor(size * 0.34)
                 : Math.floor(size * 0.42)
  return (
    <div title={tt} style={{
      '--risk-size': `${size}px`,
      '--risk-color': score.color,
    }} className="risk-badge">
      <span className="risk-badge__num" style={{ fontSize }}>{score.score}</span>
    </div>
  )
}

const MetricCard = ({ t }) => (
  <div className="metric-card" title={t.tooltip} style={{ '--metric': t.color }}>
    <div className="metric-card__label">{t.label}</div>
    <div className="metric-card__num">{t.num}</div>
    <div className="metric-card__sub">{t.sub}</div>
  </div>
)

export default function Dashboard({ store, onOpen }) {
  const { projects } = store

  const [triageByProj, setTriageByProj] = useState({})

  useEffect(() => {
    let cancelled = false
    Promise.all(projects.map(p =>
      fetchTriage(p._uuid || p.id)
        .then(entries => ({ id: p.id, entries }))
        .catch(() => ({ id: p.id, entries: [] }))
    )).then(results => {
      if (cancelled) return
      const map = {}
      results.forEach(r => { map[r.id] = r.entries || [] })
      setTriageByProj(map)
    })
    return () => { cancelled = true }
  }, [projects.length, projects.map(p => p._uuid || p.id).join(',')])

  const metrics = useMemo(() => {
    const total     = projects.length
    const allVulns  = projects.reduce((n, p) => n + (p.t || 0), 0)
    const critHigh  = projects.reduce((n, p) => n + (p.s ? p.s.C + p.s.H : 0), 0)
    const withPoc   = projects.filter(p => p.poc).length
    const withToxic = projects.filter(p => p.tox).length
    const totalTriaged = Object.values(triageByProj).reduce((n, arr) => n + (arr?.length || 0), 0)
    const openVulns = Math.max(0, allVulns - totalTriaged)
    return { total, allVulns, critHigh, withPoc, withToxic, totalTriaged, openVulns }
  }, [projects, triageByProj])

  const aggRisk = useMemo(() => aggregateRiskScore(projects), [projects])
  const projectRisk = useMemo(() => {
    const m = {}
    projects.forEach(p => { m[p.id] = computeRiskScore(p) })
    return m
  }, [projects])

  const tilesRow1 = [
    { label: 'Projects',     num: metrics.total,        color: 'var(--low)',   sub: 'total tracked' },
    { label: 'Total CVEs',   num: metrics.allVulns,     color: 'var(--accent)',sub: 'across all projects' },
    { label: 'Open',         num: metrics.openVulns,    color: 'var(--crit)',  sub: 'not triaged' },
    { label: 'Triaged',      num: metrics.totalTriaged, color: 'var(--safe)',  sub: 'under analysis' },
  ]
  const tilesRow2 = [
    { label: 'Critical + High', num: metrics.critHigh,  color: 'var(--crit)',  sub: 'highest priority' },
    { label: 'With PoC',        num: metrics.withPoc,   color: 'var(--high)',  sub: 'projects with public PoC' },
    { label: 'With Toxic',      num: metrics.withToxic, color: 'var(--crit)',  sub: 'flagged toxic deps' },
    { label: 'Risk Score',      num: aggRisk?.score ?? 0, color: aggRisk?.color || 'var(--dim)', sub: 'portfolio total',
      tooltip: aggRisk ? `Σ critical×10 + high×5 + medium×3 + low×1 + unassigned×5` : undefined },
  ]

  const hasData = projects.some(p => p.t != null)

  return (
    <div className="dashboard">
      <div className="dash-hero">
        <div>
          <h2 className="dash-title">Overview</h2>
          <div className="dash-sub">
            {metrics.total === 0 ? 'No projects yet' : `${metrics.total} project${metrics.total === 1 ? '' : 's'} · ${metrics.allVulns} total CVE${metrics.allVulns === 1 ? '' : 's'} · ${metrics.openVulns} open`}
          </div>
        </div>
        {hasData && (
          <div className="dash-risk-callout">
            <RiskBadge score={aggRisk} size={46} />
            <div>
              <div className="dash-risk-callout__label">Portfolio risk</div>
              <div className="dash-risk-callout__text">Prioritize open critical, KEV, PoC, and toxic dependency signals first.</div>
            </div>
          </div>
        )}
      </div>

      {hasData && (
        <div className="dash-metrics">
          {[...tilesRow1, ...tilesRow2].map(t => <MetricCard key={t.label} t={t} />)}
        </div>
      )}

      {metrics.total === 0 ? (
        <div className="empty-state">
          No projects yet<br />
          <span>Go to <b>Projects</b> and create one to get started</span>
        </div>
      ) : (
        <div className="proj-list" style={{ animation: 'fadeUp .24s ease both', animationDelay: '.08s', opacity: 0, animationFillMode: 'forwards' }}>
          <div className="proj-list-head">
            <span>Project</span>
            <span>Vulnerabilities</span>
            <span>Total CVE</span>
            <span>Flags</span>
            <span>Risk</span>
          </div>
          {projects.map((p, i) => {
            const tc = p.t > 0 ? 'var(--crit)' : p.t === 0 ? 'var(--safe)' : 'var(--dim)'
            const sevBadges = p.s
              ? [['C', 'b-c', 'Crit'], ['H', 'b-h', 'High'], ['M', 'b-m', 'Med'], ['L', 'b-l', 'Low']]
                .filter(([k]) => p.s[k] > 0)
                .map(([k, cls, lbl]) => <span key={k} className={`badge ${cls}`}>{p.s[k]} {lbl}</span>)
              : <span style={{ color: 'var(--dim)' }}>—</span>
            const risk = projectRisk[p.id]
            return (
              <div
                key={p.id}
                className="prow"
                style={{ animationDelay: `${i * .05}s`, cursor: onOpen ? 'pointer' : 'default' }}
                onClick={() => onOpen && onOpen(p.id)}
                onMouseEnter={e => { if (onOpen) e.currentTarget.style.background = 'var(--hover)' }}
                onMouseLeave={e => { e.currentTarget.style.background = '' }}
              >
                <div>
                  <div className="prow-name">{p.name}</div>
                  <div className="prow-meta">{p.pkgs > 0 ? `${p.pkgs} pkgs${p.sat ? ` · ${p.sat}` : ''}` : 'No SBOM'}</div>
                </div>
                <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap' }}>{sevBadges}</div>
                <div style={{ fontFamily: 'var(--mono)', fontSize: 13, fontWeight: 700, color: tc }}>{p.t != null ? `${p.t} CVE` : '—'}</div>
                <div style={{ display: 'flex', gap: 5 }}>
                  {p.poc && <span className="badge b-poc">PoC</span>}
                  {p.tox && <span className="badge b-toxic">☠ Toxic</span>}
                  {!p.poc && !p.tox && <span style={{ color: 'var(--dim)' }}>—</span>}
                </div>
                <div style={{ display: 'flex', alignItems: 'center' }}>
                  <RiskBadge score={risk} size={38} />
                </div>
              </div>
            )
          })}
        </div>
      )}
    </div>
  )
}
