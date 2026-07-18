
export function looksLikeGrypeReport(j) {
  if (!j || typeof j !== 'object') return false
  if (!Array.isArray(j.matches)) return false
  if (!j.descriptor || typeof j.descriptor !== 'object') return false
  return String(j.descriptor.name || '').toLowerCase() === 'grype'
}

function artifactPurl(a) {
  const p = (a?.purl || '').trim()
  if (!p) return ''
  if (p.includes('@')) return p
  const v = (a?.version || '').trim()
  return v ? `${p}@${v}` : p
}

function matchToVuln(m, ref) {
  const v = m.vulnerability || {}
  const related = Array.isArray(m.relatedVulnerabilities) ? m.relatedVulnerabilities : []
  const aliases = []
  for (const rv of related) {
    const id = (rv.id || '').trim()
    if (id && id !== v.id) aliases.push(id)
  }

  let bestV3 = 0, bestVec = '', bestEpss = 0, bestPct = 0
  const checkCvss = c => {
    if (String(c.version || '').startsWith('3')) {
      const score = c.metrics?.baseScore || 0
      if (score > bestV3) { bestV3 = score; bestVec = c.vector || '' }
    }
  }
  const checkEpss = e => {
    if ((e.epss || 0) > bestEpss) { bestEpss = e.epss; bestPct = e.percentile || 0 }
  }
  for (const c of (v.cvss || [])) checkCvss(c)
  for (const e of (v.epss || [])) checkEpss(e)
  for (const rv of related) {
    for (const c of (rv.cvss || [])) checkCvss(c)
    for (const e of (rv.epss || [])) checkEpss(e)
  }

  const fixed = Array.isArray(v.fix?.versions) ? v.fix.versions.slice() : []
  const description = (v.description || '').trim()
  const summary = description.split(/\r?\n/)[0] || description

  return {
    id: v.id || '',
    aliases,
    title: summary,
    summary,
    description,
    severity: String(v.severity || '').toUpperCase(),
    cvss: bestV3,
    cvssV3: bestV3,
    cvssV2: 0,
    cvssV4: 0,
    cvssVector: bestVec,
    epss: bestEpss,
    epssPercentile: bestPct,
    fixed,
    fix: fixed.join(', '),
    fixedVersion: fixed[0] || '',
    fixAvailable: fixed.length > 0,
    references: [...(v.urls || []), ...related.flatMap(rv => rv.urls || [])],
    affects: [{ ref }],
  }
}

export function parseGrypeReport(j) {
  const ver = (j.descriptor?.version || '').replace(/^v/i, '')
  const scanner = `grype${ver ? ` ${ver}` : ''}`
  const matches = Array.isArray(j.matches) ? j.matches : []

  const compByKey = new Map()
  const order = []
  const sbomVulns = []

  for (const m of matches) {
    const a = m.artifact || {}
    const name = (a.name || '').trim()
    const version = (a.version || '').trim()
    if (!name) continue
    const purl = artifactPurl(a)
    const key = purl || `${name}@${version}`
    if (!compByKey.has(key)) {
      const licenses = (a.licenses || []).map(l =>
        ({ license: { id: typeof l === 'string' ? l : (l.name || '') } })
      )
      compByKey.set(key, {
        'bom-ref': key, _sbomRef: key, _sbomRel: 'direct',
        type: 'library',
        name,
        version,
        purl,
        licenses,
      })
      order.push(key)
    }
    sbomVulns.push(matchToVuln(m, key))
  }

  const components = order.map(k => compByKey.get(k))
  return {
    scanner,
    fmt: `Grype${ver ? ` ${ver}` : ''}`,
    components,
    scanComponents: components,
    sbomDeps: {},
    sbomRoots: [],
    sbomVulns,
    totalComponents: components.length,
  }
}
