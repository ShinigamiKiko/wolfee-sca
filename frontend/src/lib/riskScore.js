
function severityCount(project) {
  const s = project?.s || {}
  return {
    critical:   s.C || 0,
    high:       s.H || 0,
    medium:     s.M || 0,
    low:        s.L || 0,
    unassigned: s.U || 0,
  }
}

function colorForScore(score) {
  if (score === 0)   return '#1a8a5a'
  if (score <= 25)   return '#2a6aaa'
  if (score <= 75)   return '#a88020'
  if (score <= 200)  return '#c87030'
  return '#d04060'
}

export function computeRiskScore(project) {
  if (!project) return null
  const c = severityCount(project)
  const score = c.critical * 10 + c.high * 5 + c.medium * 3 + c.low * 1 + c.unassigned * 5
  return {
    score,
    color: colorForScore(score),
    breakdown: c,
  }
}

export function aggregateRiskScore(projects = []) {
  const scored = projects.map(p => computeRiskScore(p)).filter(Boolean)
  if (!scored.length) return null
  const total = scored.reduce((n, s) => n + s.score, 0)
  const breakdown = scored.reduce((acc, s) => ({
    critical:   acc.critical   + s.breakdown.critical,
    high:       acc.high       + s.breakdown.high,
    medium:     acc.medium     + s.breakdown.medium,
    low:        acc.low        + s.breakdown.low,
    unassigned: acc.unassigned + s.breakdown.unassigned,
  }), { critical: 0, high: 0, medium: 0, low: 0, unassigned: 0 })
  return {
    score: total,
    color: colorForScore(total),
    breakdown,
    projectCount: scored.length,
  }
}
