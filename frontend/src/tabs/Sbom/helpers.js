export const COL = { CRITICAL: '#e0284a', HIGH: '#d45a0a', MEDIUM: '#b88a00', LOW: '#1a5fff', UNKNOWN: '#94aac0' }
export const BG = { CRITICAL: 'rgba(224,40,74,.08)', HIGH: 'rgba(212,90,10,.08)', MEDIUM: 'rgba(184,138,0,.07)', LOW: 'rgba(26,95,255,.08)', UNKNOWN: 'rgba(148,170,192,.1)' }

export const normSeverity = (v) => {
  const sev = (v?.severity || '').toString().trim().toUpperCase()
  if (['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].includes(sev)) return sev
  const cs = (v?.cvss?.cvss3?.severity || v?.cvss?.cvss2?.severity || '').toString().trim().toUpperCase()
  if (['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].includes(cs)) return cs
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
    const c = v.aliases.find(a => typeof a === 'string' && a.startsWith('CVE-'))
    if (c) return c
  }
  if (typeof v?.id === 'string' && v.id.startsWith('CVE-')) return v.id
  return ''
}

export const getLicense = (c, sd) => {
  if (c.licenses?.length) {
    const l = c.licenses[0]
    return l?.license?.id || l?.license?.name || l?.expression || null
  }
  return sd?.license || null
}

export const licenseRisk = (lic) => {
  if (!lic) return null
  const l = lic.toUpperCase()
  if (/AGPL|SSPL|EUPL|OSL|CDDL/.test(l)) return { label: lic, color: '#e0284a', bg: 'rgba(224,40,74,.08)', border: 'rgba(224,40,74,.2)' }
  if (/\bGPL\b|LGPL|MPL|EPL/.test(l)) return { label: lic, color: '#d45a0a', bg: 'rgba(212,90,10,.08)', border: 'rgba(212,90,10,.2)' }
  if (/MIT|APACHE|BSD|ISC|WTFPL|UNLICENSE/.test(l)) return { label: lic, color: '#0a9e7e', bg: 'rgba(10,158,126,.08)', border: 'rgba(10,158,126,.2)' }
  return { label: lic, color: 'var(--dim)', bg: 'var(--bg)', border: 'var(--border)' }
}

export function buildChain(pkgName, pkgRef, project) {
  const sbomDeps = project?.sbomDeps || {}
  const components = project?.components || []
  const refToName = {}
  const nameToRef = {}
  components.forEach(c => {
    if (c['bom-ref']) { refToName[c['bom-ref']] = c.name; nameToRef[c.name] = c['bom-ref'] }
  })
  const targetRef = pkgRef || nameToRef[pkgName] || pkgName

  const parentMap = {}
  Object.entries(sbomDeps).forEach(([parentRef, children]) => {
    ;(children || []).forEach(childRef => {
      if (!parentMap[childRef]) parentMap[childRef] = new Set()
      parentMap[childRef].add(parentRef)
    })
  })

  const directRefs = new Set(components.filter(c => c._sbomRel === 'direct' && c['bom-ref']).map(c => c['bom-ref']))
  const chainRefs = [targetRef]
  const visited = new Set([targetRef])
  let cur = targetRef
  for (let i = 0; i < 20; i++) {
    const parents = [...(parentMap[cur] || [])]
    if (!parents.length) break
    const next = parents.find(p => directRefs.has(p)) || parents[0]
    if (visited.has(next)) break
    chainRefs.unshift(next); visited.add(next)
    if (directRefs.has(next)) break
    cur = next
  }

  const chain = chainRefs.map(ref => refToName[ref] || ref)
  const rootRef = chainRefs[0]
  const rootComp = components.find(c => c['bom-ref'] === rootRef)
  return { chain, root: chain[0], rootVer: rootComp?.version || '' }
}
