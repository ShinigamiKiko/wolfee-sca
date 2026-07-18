import { vulnIdentity } from './helpers'

const pad2 = n => String(n).padStart(2, '0')

export const fmtFullDateTime = d => !(d instanceof Date) || Number.isNaN(d.getTime())
  ? ''
  : `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())}  ${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`

export const relBadgeMiniStyle = rel => ({
  fontSize: 9,
  fontWeight: 700,
  color: rel.key === 'direct' ? 'var(--safe)' : rel.key === 'mixed' ? 'var(--high)' : 'var(--sub)',
  background: rel.key === 'direct' ? 'rgba(26,138,90,.08)' : rel.key === 'mixed' ? 'rgba(200,112,48,.08)' : 'var(--card)',
  border: '1px solid var(--border)',
  borderRadius: 4,
  padding: '1px 6px',
  textTransform: 'uppercase',
  letterSpacing: '.04em',
})

export const SEV_LABEL = { C: 'Critical', H: 'High', M: 'Medium', L: 'Low', U: 'Unknown' }

export function buildFullyTriagedKeys(projects, triageByProject) {
  const appearances = new Map()
  const triagedIn = new Map()

  projects.forEach(p => {
    ;(p.scanResults || []).forEach(sr => {
      ;(sr.vulns || []).forEach(v => {
        const ids = [v?.id, v?.cve, v?.ghsa, ...(v?.aliases || [])]
          .filter(Boolean)
          .map(x => x.toUpperCase())
        ids.forEach(id => {
          const k = `${id}|${sr.pkg}|${sr.ver}`
          if (!appearances.has(k)) appearances.set(k, new Set())
          appearances.get(k).add(p.id)
        })
      })
    })
  })

  Object.entries(triageByProject).forEach(([projectId, entries]) => {
    ;(entries || []).forEach(e => {
      const k = `${(e.vulnId || '').toUpperCase()}|${e.pkg}|${e.ver}`
      if (!triagedIn.has(k)) triagedIn.set(k, new Set())
      triagedIn.get(k).add(projectId)
    })
  })

  const fully = new Set()
  appearances.forEach((projs, k) => {
    const tri = triagedIn.get(k)
    if (tri && projs.size > 0 && [...projs].every(pid => tri.has(pid))) fully.add(k)
  })

  return fully
}

export function isFullyTriaged(v, pkgName, pkgVer, fullyTriagedKeys) {
  const ids = [v?.id, v?.cve, v?.ghsa, ...(v?.aliases || [])]
    .filter(Boolean)
    .map(x => x.toUpperCase())
  return ids.some(id => fullyTriagedKeys.has(`${id}|${pkgName}|${pkgVer}`))
}

export function matchesPackage(p, { search, projectFilter, filter }) {
  const q = search.toLowerCase()
  if (projectFilter !== 'all' && p.projectId !== projectFilter) return false
  if (filter === 'C' && p.topSev !== 'C') return false
  if (filter === 'H' && p.topSev !== 'H') return false
  if (filter === 'M' && p.topSev !== 'M') return false
  if (filter === 'kev' && !p.vulns.some(v => v?.inKev)) return false
  if (filter === 'poc' && !p.vulns.some(v => v?.pocs?.length)) return false
  if (!q) return true

  return p.pkg.toLowerCase().includes(q)
    || (p.projectName || '').toLowerCase().includes(q)
    || p.vulns.some(v => (vulnIdentity(v) || '').toLowerCase().includes(q) || (v?.summary || '').toLowerCase().includes(q))
}

export function matchesCve(item, { search, projectFilter, filter }) {
  const q = search.toLowerCase()
  if (projectFilter !== 'all' && item.projectId !== projectFilter) return false
  if (filter === 'C' && item.sev !== 'C') return false
  if (filter === 'H' && item.sev !== 'H') return false
  if (filter === 'M' && item.sev !== 'M') return false
  if (filter === 'kev' && !item.v?.inKev) return false
  if (filter === 'poc' && !item.v?.pocs?.length) return false
  if (!q) return true

  return (cveId(item.v) || item.v?.id || '').toLowerCase().includes(q)
    || (item.v?.summary || '').toLowerCase().includes(q)
    || item.pkg.toLowerCase().includes(q)
    || (item.projectName || '').toLowerCase().includes(q)
}

export function sortPackages(a, b, sortBy) {
  if (sortBy === 'date') {
    const aT = a.uploadedAt ? a.uploadedAt.getTime() : 0
    const bT = b.uploadedAt ? b.uploadedAt.getTime() : 0
    const diff = bT - aT
    if (diff !== 0) return diff
    return (a.pkg || '').localeCompare(b.pkg || '')
  }
  const diff = (b.vulns.length || 0) - (a.vulns.length || 0)
  if (diff !== 0) return diff
  return (a.pkg || '').localeCompare(b.pkg || '')
}

export function sortCves(a, b, sortBy) {
  if (sortBy === 'date') {
    const aT = a.uploadedAt ? a.uploadedAt.getTime() : 0
    const bT = b.uploadedAt ? b.uploadedAt.getTime() : 0
    const diff = bT - aT
    if (diff !== 0) return diff
  }
  return b.score - a.score
}
