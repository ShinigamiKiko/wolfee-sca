import { isVersionAtLeast, mergeVuln, normalizeFindingVuln, sameVuln, sbomFromComponents, uid } from './helpers'

export function buildFindingsResults(project, findings, components, opts = {}) {
  const p = project
  const createNewScan = !!opts.createNewScan
  const bomUUID = opts.bomUUID || null

  const compByKey = new Map()
  const pkgMap = new Map()
  const componentEntry = (c = {}) => ({
    pkg: c.name || '',
    ver: c.version || '',
    purl: c.purl || c.packageUrl || '',
    rel: c.relation || 'direct',
    toxic: c.isToxic
      ? { found: true, problemType: c.toxicType, description: c.toxicDesc, commitLink: c.toxicCommit }
      : { found: false },
    malware: c.isMalware
      ? {
          found: true,
          id: c.malwareId,
          summary: c.malwareSummary,
          reference: c.malwareRef,
          discrepancy: c.malwareMismatch || '',
          sources: (c.malwareSources || []).map(name => ({ name, id: '' })),
        }
      : { found: false },
    topSev: '',
    counts: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0 },
    vulns: [],
    vulnCount: 0,
    rawDeps: [],
    gate: 'pass',
    policyAction: 'allow',
    deprecated: c.isDeprecated || false,
    licenses: c.licenses || [],
    reachable: c.reachable || '',
    importSite: c.importSite || '',
    importLine: c.importLine || '',
    packageUsage: c.packageUsage || '',
    occurrences: Array.isArray(c.occurrences) ? c.occurrences : [],
    introducedBy: c.introducedBy || '',
  })
  const makeKeys = (name, version, purl, bomRef) => {
    const keys = []
    if (bomRef) keys.push(`bomRef:${bomRef}`)
    if (purl) keys.push(`purl:${purl}`)
    keys.push(`nameVer:${name || ''}@${version || ''}`)
    return keys
  }
  for (const c of (components || [])) {
    const keys = makeKeys(c.name, c.version || '', c.purl || c.packageUrl || '', c.bomRef || c.bom_ref || c['bom-ref'] || '')
    for (const k of keys) compByKey.set(k, c)
    const seedKey = keys[keys.length - 1]
    if (!pkgMap.has(seedKey)) pkgMap.set(seedKey, componentEntry(c))
  }

  for (const f of (findings || [])) {
    if (String(f.delta || '').toUpperCase() === 'FIXED') continue
		const findingVersion = f.component?.version || ''
		const rawFixed = f.vulnerability?.fixedVersion || f.vulnerability?.fixed || f.vulnerability?.fix || ''
		const findingFixed = Array.isArray(rawFixed) ? rawFixed[0] || '' : rawFixed
		if (findingVersion && findingFixed && isVersionAtLeast(findingVersion, findingFixed)) continue

    const keyCandidates = makeKeys(
      f.component?.name || '',
      f.component?.version || '',
      f.componentPurl || f.component?.purl || f.component?.packageUrl || '',
      f.component?.bomRef || f.component?.bom_ref || f.component?.['bom-ref'] || '',
    )
    const key = keyCandidates[keyCandidates.length - 1]
    const comp = compByKey.get(keyCandidates[0]) || compByKey.get(keyCandidates[1]) || compByKey.get(keyCandidates[2]) || {}

    if (!pkgMap.has(key)) pkgMap.set(key, componentEntry({
      ...comp,
      name: f.component?.name || comp.name,
      version: f.component?.version || comp.version,
      purl: f.componentPurl || f.component?.purl || f.component?.packageUrl || comp.purl || '',
      relation: comp.relation || f.componentRelation || 'direct',
    }))

    const entry = pkgMap.get(key)
    if (entry && comp) {
      if (!entry.reachable && comp.reachable) entry.reachable = comp.reachable
      if (!entry.packageUsage && comp.packageUsage) entry.packageUsage = comp.packageUsage
      if (!entry.importSite && comp.importSite) entry.importSite = comp.importSite
      if (!entry.importLine && comp.importLine) entry.importLine = comp.importLine
      if (!entry.introducedBy && comp.introducedBy) entry.introducedBy = comp.introducedBy
      if ((!entry.occurrences || entry.occurrences.length === 0) && Array.isArray(comp.occurrences) && comp.occurrences.length) entry.occurrences = comp.occurrences
      if (!entry.purl && (comp.purl || comp.packageUrl)) entry.purl = comp.purl || comp.packageUrl
    }
    const v = f.vulnerability || {}
    const normalizedV = normalizeFindingVuln(v, f.attribution)
    const sev = (v.severity || 'UNKNOWN').toUpperCase()
    const isCounted = !!(normalizedV.cve || normalizedV.ghsa || normalizedV.malwareId || normalizedV.id || v.vulnId || v.uuid)

    const pocs = (normalizedV.pocs || []).filter(pp => pp.url && pp.url !== '#')
    const incomingVuln = {
      id: normalizedV.id || v.vulnId || v.uuid || '',
      cve: normalizedV.cve,
      ghsa: normalizedV.ghsa,
      summary: v.title || '',
      details: v.details || '',
      published: v.published || '',
      severity: sev,
      fix: v.fix || '',
      fixedVersion: (() => {
        const fixed = v.fixedVersion || v.fixed || v.fix || ''
        return Array.isArray(fixed) ? fixed[0] || '' : fixed
      })(),
      fixAvailable: v.fixAvailable || false,
      aliases: normalizedV.aliases,
      refs: normalizedV.refs,
      inKev: v.kev === true,
      isMalware: v.isMalware === true,
      malwareRef: normalizedV.malwareId || v.malwareRef || '',
      pocs: pocs.length > 0 ? pocs : (v.hasPoC ? [{ url: '#', name: 'PoC available' }] : []),
      cvss: (v.cvssV3 > 0 || v.cvssV2 > 0 || v.cvssV4 > 0) ? {
        cvss3: v.cvssV3 > 0 ? { score: v.cvssV3, severity: sev, vector: v.cvss3Vector || '', scope: v.cvss3Scope || '' } : null,
        cvss2: v.cvssV2 > 0 ? { score: v.cvssV2, vector: v.cvss2Vector || '' } : null,
        cvss4: v.cvssV4 > 0 ? { score: v.cvssV4, vector: v.cvss4Vector || '', scope: v.cvss4Scope || '' } : null,
      } : null,
      epss: normalizedV.hasEpss ? { epss: normalizedV.epssScore, percentile: normalizedV.epssPercentile } : null,
      fromGrype: v.fromGrype === true,
      reachable: v.reachable || '',
      callSite: v.callSite || '',
      callLine: v.callLine || '',
      gate: f.gate || 'pass',
      policyAction: f.policyAction || 'allow',
      policyWhy: f.policyWhy || '',
      delta: f.delta || '',
      suppressed: f.analysis?.isSuppressed || f.suppressed || false,
      analysisState: f.analysisState || f.analysis?.state || 'NOT_SET',
      analysisComment: f.analysisComment || '',
      findingUuid: f.uuid || f.findingUuid || '',
    }

    const dupIdx = (entry.vulns || []).findIndex(ex => sameVuln(ex, incomingVuln))
    if (dupIdx >= 0) entry.vulns[dupIdx] = mergeVuln(entry.vulns[dupIdx], incomingVuln)
    else {
      entry.vulns.push(incomingVuln)
      if (isCounted) entry.vulnCount++
    }

    if (isCounted) {
      if (entry.counts[sev] !== undefined) entry.counts[sev]++
      else entry.counts.UNKNOWN++
    }

    if (f.gate === 'block') entry.gate = 'block'
    else if (f.gate === 'pass' && entry.gate !== 'block') entry.gate = 'pass'
    if (f.policyAction === 'block') entry.policyAction = 'block'
    else if (f.policyAction === 'warn' && entry.policyAction !== 'block') entry.policyAction = 'warn'
  }

  const SEV_ORDER = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN']
  pkgMap.forEach(entry => {
    for (const sev of SEV_ORDER) {
      if ((entry.counts[sev] || 0) > 0) { entry.topSev = sev; break }
    }
  })

  const normKey = (name, ver) =>
    `${String(name || '').toLowerCase()}@${String(ver || '').replace(/^v/i, '')}`
  const compByNorm = new Map()
  for (const c of (components || [])) {
    if (c && c.name) compByNorm.set(normKey(c.name, c.version), c)
  }
  pkgMap.forEach(entry => {
    if (entry.reachable || entry.packageUsage || entry.importSite) return
    const c = compByNorm.get(normKey(entry.pkg, entry.ver))
    if (!c) return
    if (c.reachable) entry.reachable = c.reachable
    if (c.packageUsage) entry.packageUsage = c.packageUsage
    if (c.importSite) entry.importSite = c.importSite
    if (c.importLine) entry.importLine = c.importLine
    if (c.introducedBy) entry.introducedBy = c.introducedBy
    if (Array.isArray(c.occurrences) && c.occurrences.length && (!entry.occurrences || !entry.occurrences.length)) entry.occurrences = c.occurrences
    if (!entry.purl && (c.purl || c.packageUrl)) entry.purl = c.purl || c.packageUrl
  })

  const allRawDeps = (components || []).filter(c => c && c.name).map(c => ({
    name: c.name,
    version: c.version || '',
    system: c.system || 'NPM',
    purl: c.purl || '',
    relation: c.relation || '',
    parents: Array.isArray(c.parents) ? c.parents : [],
  }))
  for (const pkg of pkgMap.values()) pkg.rawDeps = allRawDeps

  const allPkgs = [...pkgMap.values()]
  const allVulns = allPkgs.flatMap(d => d.vulns || [])
  const seenIds = new Set()
  const uniqVulns = allVulns.filter(vv => {
    const k = vv.cve || vv.ghsa || vv.id || ''
    if (!k || seenIds.has(k)) return false
    seenIds.add(k)
    return true
  })

  const s = { C: 0, H: 0, M: 0, L: 0 }
  for (const vv of uniqVulns) {
    if (vv.severity === 'CRITICAL') s.C++
    else if (vv.severity === 'HIGH') s.H++
    else if (vv.severity === 'MEDIUM') s.M++
    else if (vv.severity === 'LOW') s.L++
  }

  const hasKev = allVulns.some(vv => vv.inKev)
  const hasPoc = allVulns.some(vv => vv.pocs?.length > 0)
  const hasTox = allPkgs.some(pkg => pkg.toxic?.found)
  const projectGate = allPkgs.some(pkg => pkg.gate === 'block') ? 'block' : 'pass'

  const existingScans = Array.isArray(p.scans) ? [...p.scans] : []
  const existingBomIdx = (createNewScan && bomUUID)
    ? existingScans.findIndex(sc => sc.bomUUID === bomUUID)
    : -1
  const activeIdx = existingBomIdx >= 0
    ? existingBomIdx
    : createNewScan
      ? -1
      : existingScans.length > 0 ? (p.activeScan >= 0 ? p.activeScan : existingScans.length - 1) : -1
  const prevScan = createNewScan ? (existingScans[existingScans.length - 1] || null) : (activeIdx > 0 ? existingScans[activeIdx - 1] : null)
  const activeRec = activeIdx >= 0 ? existingScans[activeIdx] : null
  const resolvedSbom = opts.sbom || sbomFromComponents(components)
  const pkgsCount = resolvedSbom?.totalComponents || resolvedSbom?.components?.length || activeRec?.pkgs || p.pkgs || allPkgs.length

  const nonEmpty = (v) => Array.isArray(v) ? v.length > 0
                        : (v && typeof v === 'object') ? Object.keys(v).length > 0
                        : !!v
  const hasGraph = (sb) => !!sb && nonEmpty(sb.sbomDeps)
  const graphSrc = hasGraph(resolvedSbom) ? resolvedSbom
                 : hasGraph(activeRec)    ? activeRec
                 : hasGraph(p)            ? p
                 : resolvedSbom

  const scanRecord = {
    ...(activeRec || {}),
    id: activeRec?.id || uid(),
    at: (() => {
      const v = activeRec?.at || opts.at
      if (!v) return new Date()
      return v instanceof Date ? v : new Date(v)
    })(),
    label: `Scan ${(activeIdx >= 0 ? activeIdx : existingScans.length) + 1}`,
    pkgs: pkgsCount,
    s,
    t: uniqVulns.length,
    poc: hasPoc,
    tox: hasTox,
    gate: projectGate,
    scanResults: allPkgs,
    bomUUID: bomUUID || activeRec?.bomUUID || null,
    diffCve: prevScan?.t != null ? uniqVulns.length - prevScan.t : null,
    components: graphSrc?.components || resolvedSbom?.components || activeRec?.components || p.components,
    scanComponents: graphSrc?.scanComponents || resolvedSbom?.scanComponents || activeRec?.scanComponents || p.scanComponents,
    sbomDeps: graphSrc?.sbomDeps || activeRec?.sbomDeps || p.sbomDeps,
    sbomRoots: graphSrc?.sbomRoots || activeRec?.sbomRoots || p.sbomRoots,
    fmt: graphSrc?.fmt || resolvedSbom?.fmt || activeRec?.fmt || p.fmt,
    scanner: graphSrc?.scanner || resolvedSbom?.scanner || activeRec?.scanner || p.scanner || null,
  }

  const updatedScans = activeIdx >= 0
    ? existingScans.map((sc, i) => i === activeIdx ? scanRecord : sc)
    : [...existingScans, scanRecord]

  return { allPkgs, uniqVulns, s, hasKev, hasPoc, hasTox, projectGate, scanRecord, updatedScans, bomUUID }
}
