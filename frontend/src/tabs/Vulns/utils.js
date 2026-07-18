export const COL = { CRITICAL: 'var(--crit)', HIGH: 'var(--high)', MEDIUM: 'var(--med)', LOW: 'var(--low)', UNKNOWN: 'var(--dim)' }
export const BG = { CRITICAL: 'var(--crit-bg)', HIGH: 'var(--high-bg)', MEDIUM: 'var(--med-bg)', LOW: 'var(--low-bg)', UNKNOWN: 'var(--dim-bg)' }

export const normalizeSeverity = (v) => {
  const direct = (v?.severity || '').toString().trim().toUpperCase()
  if (COL[direct]) return direct
  const cvssSev = (v?.cvss?.cvss3?.severity || v?.cvss?.cvss2?.severity || '').toString().trim().toUpperCase()
  if (COL[cvssSev]) return cvssSev
  const score = v?.cvss?.cvss3?.score ?? v?.cvss?.cvss4?.score ?? v?.cvss?.cvss2?.score
  if (typeof score === 'number') {
    if (score >= 9) return 'CRITICAL'
    if (score >= 7) return 'HIGH'
    if (score >= 4) return 'MEDIUM'
    if (score > 0) return 'LOW'
  }
  return 'UNKNOWN'
}

export const cveOf = (v) => {
  if (v?.cve?.startsWith?.('CVE-')) return v.cve
  if (Array.isArray(v?.aliases)) {
    const cve = v.aliases.find(a => typeof a === 'string' && a.startsWith('CVE-'))
    if (cve) return cve
  }
  if (typeof v?.id === 'string' && v.id.startsWith('CVE-')) return v.id
  return ''
}

export const ghsaOf = (v) => {
  if (v?.id?.startsWith?.('GHSA-')) return v.id
  if (Array.isArray(v?.aliases)) {
    const ghsa = v.aliases.find(a => typeof a === 'string' && a.startsWith('GHSA-'))
    if (ghsa) return ghsa
  }
  return ''
}

export const malwareOf = (v, pkg) => {
  if (typeof v?.malwareRef === 'string' && v.malwareRef.startsWith('MAL-')) return v.malwareRef
  if (typeof v?.id === 'string' && v.id.startsWith('MAL-')) return v.id
  if (Array.isArray(v?.aliases)) {
    const mal = v.aliases.find(a => typeof a === 'string' && a.startsWith('MAL-'))
    if (mal) return mal
  }
  if ((v?.isMalware || pkg?.malware?.found) && typeof pkg?.malware?.id === 'string' && pkg.malware.id.startsWith('MAL-')) {
    return pkg.malware.id
  }
  return ''
}

export const primaryVulnId = (v) => cveOf(v) || ghsaOf(v) || malwareOf(v) || v?.id || ''
export const vulnIdentity = (v) => cveOf(v) || ghsaOf(v) || malwareOf(v) || v?.id || (Array.isArray(v?.aliases) ? (v.aliases.find(a => typeof a === 'string' && a.trim()) || '') : '')

export const sameVuln = (a, b) => {
  const ai = vulnIdentity(a) || primaryVulnId(a)
  const bi = vulnIdentity(b) || primaryVulnId(b)
  if (ai && bi && ai === bi) return true
  const aa = new Set([...(a?.aliases || []), a?.id, a?.cve].filter(Boolean))
  const ba = new Set([...(b?.aliases || []), b?.id, b?.cve].filter(Boolean))
  for (const x of aa) if (ba.has(x)) return true
  return false
}

export const prettyDate = (s) => {
  if (!s) return '—'
  const d = new Date(s)
  return Number.isNaN(d.getTime()) ? s : d.toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' })
}

export const packageTopSeverity = (pkg) => {
  for (const s of ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']) {
    if ((pkg?.counts?.[s] || 0) > 0) return s
  }
  return pkg?.topSev || 'UNKNOWN'
}
