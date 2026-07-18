export const SEV_COL  = { C:'var(--crit)', H:'var(--high)', M:'var(--med)', L:'var(--low)', U:'var(--dim)' }
export const SEV_FULL = { C:'CRITICAL', H:'HIGH', M:'MEDIUM', L:'LOW', U:'UNKNOWN' }
export const PROJ_COL = { 'backend-api':'var(--low)', 'frontend-app':'var(--safe)', 'payments-svc':'var(--high)' }

const SEV_MAP = { CRITICAL:'C', HIGH:'H', MEDIUM:'M', LOW:'L', UNKNOWN:'U' }

export const normSev = v => {
  const raw = (v?.severity || v?.sev || '').toString().trim().toUpperCase()
  if (SEV_COL[raw]) return raw
  if (SEV_MAP[raw]) return SEV_MAP[raw]

  const s = v?.cvss?.cvss3?.score ?? v?.cvss?.cvss4?.score ?? v?.cvss?.cvss2?.score
  if (typeof s === 'number') {
    if (s >= 9) return 'C'
    if (s >= 7) return 'H'
    if (s >= 4) return 'M'
    if (s > 0) return 'L'
  }
  return 'U'
}

export const cveId = v => {
  if (v?.cve?.startsWith?.('CVE-')) return v.cve
  if (Array.isArray(v?.aliases)) {
    const c = v.aliases.find(a => a?.startsWith?.('CVE-'))
    if (c) return c
  }
  if (v?.id?.startsWith?.('CVE-')) return v.id
  return ''
}

export const ghsaId = v => {
  if (v?.id?.startsWith?.('GHSA-')) return v.id
  if (Array.isArray(v?.aliases)) {
    const g = v.aliases.find(a => a?.startsWith?.('GHSA-'))
    if (g) return g
  }
  return ''
}

export const malwareId = v => {
  if (typeof v?.malwareRef === 'string' && v.malwareRef.startsWith('MAL-')) return v.malwareRef
  if (typeof v?.id === 'string' && v.id.startsWith('MAL-')) return v.id
  if (Array.isArray(v?.aliases)) {
    const m = v.aliases.find(a => a?.startsWith?.('MAL-'))
    if (m) return m
  }
  return ''
}

export const primaryVulnId = v => cveId(v) || ghsaId(v) || malwareId(v) || v?.id || ''
export const vulnIdentity = v => primaryVulnId(v) || (Array.isArray(v?.aliases) ? (v.aliases.find(a => typeof a === 'string' && a.trim()) || '') : '')

export const prettyDate = s => {
  try {
    return new Date(s).toLocaleDateString('en-US', { month:'short', day:'numeric', year:'numeric' })
  } catch {
    return s || '—'
  }
}

export function buildPkgs(projects) {
  const map = new Map()
  for (const proj of projects) {
    const lastScan = (proj.scans || []).slice(-1)[0]
    const lastScanAt = lastScan?.at instanceof Date ? lastScan.at
      : (lastScan?.at ? new Date(lastScan.at) : null)

    for (const sr of proj.scanResults || []) {
      const key = (proj.id || proj.name) + '|' + sr.pkg + '@' + (sr.sys || '') + '@' + (sr.ver || '')
      if (!map.has(key)) {
        map.set(key, {
          pkg: sr.pkg,
          ver: sr.ver,
          sys: sr.sys,
          projectId:   proj.id,
          projectName: proj.name || proj.id,
          uploadedAt:  lastScanAt,
          topSev: 'U',
          toxic: false,
          vulns: sr.vulns || [],
          occurrences: [],
        })
      }
      const entry = map.get(key)
      entry.occurrences.push({ proj: proj.name || proj.id, ver: sr.ver, rel: sr.rel, vulnCount: sr.vulnCount || 0 })
      if (sr.toxic?.found) entry.toxic = true

      for (const v of sr.vulns || []) {
        const vid = vulnIdentity(v)
        if (vid) {
          if (!entry.vulns.find(x => vulnIdentity(x) === vid)) entry.vulns.push(v)
        } else {
          const sum = v?.summary || ''
          if (!entry.vulns.find(x => x.summary === sum)) entry.vulns.push(v)
        }
      }
    }
  }

  const pkgs = [...map.values()]
  const rank = { C:4, H:3, M:2, L:1, U:0 }

  pkgs.forEach(p => {
    p.topSev = p.vulns.reduce((best, v) => {
      const s = normSev(v)
      return rank[s] > rank[best] ? s : best
    }, 'U')

    p.vulns.sort((a, b) =>
      (b?.cvss?.cvss3?.score ?? b?.cvss?.cvss4?.score ?? b?.cvss?.cvss2?.score ?? 0)
      - (a?.cvss?.cvss3?.score ?? a?.cvss?.cvss4?.score ?? a?.cvss?.cvss2?.score ?? 0)
    )
  })

  pkgs.sort((a, b) => (rank[b.topSev] || 0) - (rank[a.topSev] || 0))

  return pkgs.filter(p =>
    p.vulns.some(v => v && vulnIdentity(v)) ||
    p.occurrences.some(o => o.vulnCount > 0)
  )
}

export function buildChain(pkgName, projects) {
  for (const proj of (projects || [])) {
    const sbomDeps = proj.sbomDeps || {}
    const components = proj.components || []
    if (!Object.keys(sbomDeps).length || !components.length) continue

    const refToName = {}
    const nameToRef = {}
    components.forEach(c => {
      if (c['bom-ref']) {
        refToName[c['bom-ref']] = c.name
        nameToRef[c.name] = c['bom-ref']
      }
    })

    const targetRef = nameToRef[pkgName]
    if (!targetRef) continue

    const parentMap = {}
    Object.entries(sbomDeps).forEach(([parentRef, children]) => {
      ;(children || []).forEach(childRef => {
        if (!parentMap[childRef]) parentMap[childRef] = new Set()
        parentMap[childRef].add(parentRef)
      })
    })

    const directRefs = new Set(
      components.filter(c => c._sbomRel === 'direct' && c['bom-ref']).map(c => c['bom-ref'])
    )

    const chainRefs = [targetRef]
    const visited = new Set([targetRef])
    let cur = targetRef
    for (let i = 0; i < 20; i++) {
      const parents = [...(parentMap[cur] || [])]
      if (!parents.length) break
      const next = parents.find(p => directRefs.has(p)) || parents[0]
      if (visited.has(next)) break
      chainRefs.unshift(next)
      visited.add(next)
      if (directRefs.has(next)) break
      cur = next
    }

    if (chainRefs.length > 1) {
      const chain = chainRefs.map(ref => refToName[ref] || ref)
      const rootComp = components.find(c => c['bom-ref'] === chainRefs[0])
      return { chain, root: chain[0], rootVer: rootComp?.version || '' }
    }
  }

  const parentMap = {}
  const rootNames = new Set()
  const rootVers = {}
  for (const proj of (projects || [])) {
    for (const sr of (proj.scanResults || [])) {
      if (sr.rel === 'direct') {
        rootNames.add(sr.pkg)
        rootVers[sr.pkg] = sr.ver
      }
      for (const d of (sr.rawDeps || [])) {
        if (!parentMap[d.name]) parentMap[d.name] = new Set()
        if (d.parents?.length) d.parents.forEach(p => parentMap[d.name].add(p))
        else parentMap[d.name].add(sr.pkg)
      }
    }
  }

  const chain = [pkgName]
  const visited = new Set([pkgName])
  let cur = pkgName
  for (let i = 0; i < 20; i++) {
    const parents = [...(parentMap[cur] || [])]
    if (!parents.length) break
    const next = parents.find(p => rootNames.has(p)) || parents[0]
    if (visited.has(next)) break
    chain.unshift(next)
    visited.add(next)
    if (rootNames.has(next)) break
    cur = next
  }
  const root = chain[0]
  return { chain, root, rootVer: rootVers[root] || '' }
}

export function getPkgRelLabel(pkg) {
  const rels = new Set((pkg?.occurrences || []).map(o => (o.rel || 'transitive').toLowerCase()))
  const hasDirect = rels.has('direct')
  const hasTrans = rels.has('transitive')
  if (hasDirect && hasTrans) return { key:'mixed', label:'Direct + transitive' }
  if (hasDirect) return { key:'direct', label:'Direct' }
  return { key:'transitive', label:'Transitive' }
}
