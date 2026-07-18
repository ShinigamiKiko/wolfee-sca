import { normSeverity, normalizeDep, normalizeVuln, pickCve, uid, vulnIdentity } from './helpers'

export function buildScanResultsFromRaw(project, rawResults, createNewScan) {
  const p = project
  const norm = (v) => (v || '').toString().trim().toLowerCase()
  const relByBomRef = new Map()
  const relByPurl = new Map()
  const relByNV = new Map()
  ;(p.components || []).forEach(c => {
    const rel = c?._sbomRel
    if (!rel) return
    const bomRef = c?.['bom-ref'] ? c['bom-ref'] : c?._sbomRef
    if (bomRef) relByBomRef.set(bomRef, rel)
    if (c?.purl) relByPurl.set(norm(c.purl), rel)
    if (c?.name) relByNV.set(`${norm(c.name)}@${c?.version || ''}`, rel)
  })
  const resolveRel = ({ bomRef, purl, name, version }, fallback = 'transitive') => {
    if (bomRef && relByBomRef.has(bomRef)) return relByBomRef.get(bomRef)
    if (purl && relByPurl.has(norm(purl))) return relByPurl.get(norm(purl))
    const key = `${norm(name)}@${version || ''}`
    if (relByNV.has(key)) return relByNV.get(key)
    return fallback
  }

  const pkgMap = new Map()

  rawResults.forEach(sr => {
    const allDeps = (sr.deps || sr.Deps || []).map(normalizeDep)
    const srPkgName = sr.package || sr.Package || sr._name || ''
    const rootDep = allDeps.find(d =>
      (d.relation === 'DIRECT' || d.relation === 'SELF') &&
      d.name?.toLowerCase() === srPkgName.toLowerCase()
    ) || allDeps.find(d => d.relation === 'DIRECT' || d.relation === 'SELF') || allDeps[0]

    if (!rootDep) return

    const rootKey = sr._purl || (rootDep.name + '@' + rootDep.version)
    const rootRel = resolveRel(
      { bomRef: sr._bomRef, purl: sr._purl, name: rootDep.name, version: rootDep.version },
      'direct'
    )
    const rootVulns = (rootDep.vulns || []).map(normalizeVuln)
    const rootListedCves = rootVulns.filter(v => pickCve(v)).length
    const rootVulnCount = rootListedCves > 0 ? rootListedCves : (rootDep.malware?.found ? 0 : (rootDep.vulnCount || 0))

    if (!pkgMap.has(rootKey)) {
      pkgMap.set(rootKey, {
        pkg: rootDep.name, ver: rootDep.version, sys: rootDep.system,
        rel: rootRel,
        vulns: rootVulns,
        toxic: rootDep.toxic,
        malware: rootDep.malware,
        topSev: rootDep.topSeverity,
        counts: rootDep.counts || {},
        vulnCount: rootVulnCount,
        purl: sr._purl,
        rawDeps: allDeps.map(d => ({ ...d, parents: d.parents || [] })),
      })
    } else {
      const ex = pkgMap.get(rootKey)
      if (!ex.vulns) ex.vulns = []
      const exIds = new Set(ex.vulns.map(v => vulnIdentity(v)).filter(Boolean))
      rootVulns.forEach(v => {
        const key = vulnIdentity(v)
        if (!key || !exIds.has(key)) {
          ex.vulns.push(v)
          if (key) exIds.add(key)
        }
      })
      if (!ex.toxic?.found && rootDep.toxic?.found) ex.toxic = rootDep.toxic
      if (!ex.malware?.found && rootDep.malware?.found) ex.malware = rootDep.malware
      if (rootVulnCount > (ex.vulnCount || 0)) ex.vulnCount = rootVulnCount
      if ((ex.rawDeps || []).length < allDeps.length) ex.rawDeps = allDeps.map(d => ({ ...d, parents: d.parents || [] }))
    }

    allDeps.forEach(dep => {
      if (dep.name === rootDep.name && (dep.version || '') === (rootDep.version || '')) return
      const depKey = dep.name + '@' + (dep.version || '')
      const depVulns = (dep.vulns || []).map(normalizeVuln)
      const depListedCves = depVulns.filter(v => pickCve(v)).length
      const depVulnCount = depListedCves > 0 ? depListedCves : (dep.malware?.found ? 0 : (dep.vulnCount || 0))
      if (!pkgMap.has(depKey)) {
        const depRel = resolveRel(
          { bomRef: dep.bomRef || dep.ref || null, purl: dep.purl || null, name: dep.name, version: dep.version },
          'transitive'
        )
        pkgMap.set(depKey, {
          pkg: dep.name, ver: dep.version || '', sys: dep.system,
          rel: depRel,
          vulns: depVulns,
          toxic: dep.toxic,
          malware: dep.malware,
          topSev: dep.topSeverity || '',
          counts: dep.counts || {},
          vulnCount: depVulnCount,
          purl: null, rawDeps: [],
        })
      } else {
        const ex = pkgMap.get(depKey)
        if (!ex.vulns) ex.vulns = []
        const exIds = new Set(ex.vulns.map(v => vulnIdentity(v)).filter(Boolean))
        depVulns.forEach(v => {
          const key = vulnIdentity(v)
          if (!key || !exIds.has(key)) {
            ex.vulns.push(v)
            if (key) exIds.add(key)
          }
        })
        if (depVulnCount > (ex.vulnCount || 0)) ex.vulnCount = depVulnCount
      }
    })
  })

  const allPkgs = [...pkgMap.values()]
  const vulnPkgs = allPkgs.filter(d => (d.vulns || []).some(v => vulnIdentity(v)) || (d.vulnCount || 0) > 0)
  const allVulns = vulnPkgs.flatMap(d => d.vulns || [])
  const seenIds = new Set()
  const uniqVulns = allVulns.filter(v => {
    const k = pickCve(v)
    if (!k || seenIds.has(k)) return false
    seenIds.add(k)
    return true
  })

  const s = {
    C: uniqVulns.filter(v => normSeverity(v) === 'CRITICAL').length,
    H: uniqVulns.filter(v => normSeverity(v) === 'HIGH').length,
    M: uniqVulns.filter(v => normSeverity(v) === 'MEDIUM').length,
    L: uniqVulns.filter(v => normSeverity(v) === 'LOW').length,
  }

  const existingScans = [...(p.scans || [])]
  const activeIdx = createNewScan ? -1 : (p.activeScan >= 0 ? p.activeScan : existingScans.length - 1)
  const prevScan = createNewScan
    ? (existingScans[existingScans.length - 1] || null)
    : (activeIdx > 0 ? existingScans[activeIdx - 1] : null)
  const prevTotal = prevScan?.t ?? null

  const enriched = {
    ...(activeIdx >= 0 ? (existingScans[activeIdx] || {}) : {}),
    id: (activeIdx >= 0 ? existingScans[activeIdx]?.id : null) || uid(),
    at: (activeIdx >= 0 ? existingScans[activeIdx]?.at : null) || new Date(),
    label: `Scan ${(activeIdx >= 0 ? activeIdx : existingScans.length) + 1}`,
    pkgs: p.pkgs || allPkgs.length,
    fmt: p.fmt || '',
    scanner: p.scanner || null,
    components: p.components,
    scanComponents: p.scanComponents,
    sbomDeps: p.sbomDeps,
    sbomRoots: p.sbomRoots,
    s,
    t: uniqVulns.length,
    poc: allVulns.some(v => v.pocs?.length > 0),
    tox: allPkgs.some(d => d.toxic?.found),
    mal: allPkgs.some(d => d.malware?.found),
    scanResults: allPkgs,
    diffCve: prevTotal != null ? uniqVulns.length - prevTotal : null,
  }

  const updatedScans = activeIdx >= 0
    ? existingScans.map((sc, i) => i === activeIdx ? enriched : sc)
    : [...existingScans, enriched]

  return { allPkgs, uniqVulns, s, newScan: enriched, updatedScans }
}
