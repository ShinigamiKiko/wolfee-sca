import { looksLikeTrivyReport, parseTrivyReport } from './parsers/trivy.js'
import { looksLikeGrypeReport, parseGrypeReport } from './parsers/grype.js'
import { looksLikeWolfeeCliReport, parseWolfeeCliReport } from './parsers/wolfeecli.js'

function extractScanner(j) {
  const tools = j.metadata?.tools
  if (!tools) return null
  const list = Array.isArray(tools) ? tools : Array.isArray(tools.components) ? tools.components : null
  if (!list) return null
  const t = list.find(x => x?.name)
  if (!t) return null
  const name = String(t.name || '').toLowerCase()
  const ver = t.version ? ` ${String(t.version).replace(/^v/i, '')}` : ''
  return `${name}${ver}` || null
}

function parseCycloneDxObject(j) {
  const fmt = `CycloneDX ${j.specVersion || '1.4'}`
  const scanner = extractScanner(j) || fmt
  const allComponents = j.components || []
  const deps = j.dependencies || []

  function collectSbomVulns(components) {
    const topLevel = Array.isArray(j.vulnerabilities) ? j.vulnerabilities : []
    const perComp = []
    for (const c of components) {
      const cvulns = Array.isArray(c.vulnerabilities) ? c.vulnerabilities
                   : Array.isArray(c.vulns) ? c.vulns : []
      const ref = c['bom-ref'] || c.purl || ''
      for (const v of cvulns) {
        if (!v) continue
        const alreadyHasAffects = Array.isArray(v.affects) && v.affects.length > 0
        perComp.push(alreadyHasAffects ? v : { ...v, affects: [{ ref }] })
      }
    }
    const seen = new Set(topLevel.map(v => v.id || v.ID || '').filter(Boolean))
    return [...topLevel, ...perComp.filter(v => !seen.has(v.id || v.ID || ''))]
  }

  if (!deps.length) {
    const components = allComponents.map(c => ({ ...c, _sbomRel:'direct' }))
    return { fmt, scanner, components, scanComponents: allComponents, sbomVulns: collectSbomVulns(components) }
  }

  const rootRef = j.metadata?.component?.['bom-ref'] || null
  const depMap = Object.fromEntries(deps.map(d => [d.ref, d.dependsOn || []]))
  const directRefs = new Set()
  let graphRoots = []

  if (rootRef) {
    const rd = deps.find(d => d.ref === rootRef)
    if (rd) (rd.dependsOn || []).forEach(r => directRefs.add(r))
    graphRoots = [rootRef]
  }

  if (!directRefs.size) {
    const allDO = new Set(deps.flatMap(d => d.dependsOn || []))
    graphRoots = deps.map(d => d.ref).filter(r => r && !allDO.has(r))
    graphRoots.forEach(root => (deps.find(d => d.ref === root)?.dependsOn || []).forEach(r => directRefs.add(r)))

    allComponents.forEach(c => {
      if (c?.scope === 'required' && c['bom-ref']) directRefs.add(c['bom-ref'])
    })
  }

  const relMap = new Map([...directRefs].map(ref => [ref, 'direct']))
  const q = [...directRefs]
  while (q.length) {
    const cur = q.shift()
    for (const child of (depMap[cur] || [])) {
      if (!relMap.has(child)) { relMap.set(child, 'transitive'); q.push(child) }
    }
  }

  const components = allComponents.map(c => {
    const ref = c['bom-ref']
    let rel = ref ? relMap.get(ref) : null
    if (!rel) rel = c?.scope === 'required' ? 'direct' : 'unknown'
    return { ...c, _sbomRel: rel, _sbomRef: ref || '' }
  })
  const scanComponents = components.filter(c => c._sbomRel === 'direct')
  return {
    fmt,
    scanner,
    components,
    scanComponents,
    totalComponents: allComponents.length,
    sbomDeps: depMap,
    sbomRoots: graphRoots,
    sbomVulns: collectSbomVulns(components),
  }
}

function textOf(node, tag) {
  return node?.getElementsByTagNameNS('*', tag)?.[0]?.textContent?.trim() || ''
}

function directChild(node, localName) {
  if (!node) return null
  return Array.from(node.childNodes || []).find(n => n?.nodeType === 1 && n.localName === localName) || null
}

function parseCycloneDxXml(text) {
  if (typeof DOMParser === 'undefined') return null
  const xml = new DOMParser().parseFromString(text, 'application/xml')
  if (xml.getElementsByTagName('parsererror')?.length) return null

  const bom = xml.documentElement
  if (!bom || bom.localName !== 'bom') return null

  const xmlns = bom.getAttribute('xmlns') || bom.namespaceURI || ''
  if (!xmlns.includes('cyclonedx.org/schema/bom/')) return null
  const versionParts = xmlns.split('/').filter(Boolean)
  const specVersion = versionParts[versionParts.length - 1] || '1.6'

  const componentsNode = directChild(bom, 'components')
  const componentNodes = componentsNode
    ? Array.from(componentsNode.childNodes || []).filter(n => n?.nodeType === 1 && n.localName === 'component')
    : []
  const components = componentNodes.map(c => ({
    name: textOf(c, 'name'),
    version: textOf(c, 'version'),
    purl: textOf(c, 'purl'),
    scope: textOf(c, 'scope'),
    'bom-ref': c.getAttribute('bom-ref') || '',
  }))

  const metadataNode = directChild(bom, 'metadata')
  const metadataComp = directChild(metadataNode, 'component')
  const metadata = metadataComp
    ? { component: { 'bom-ref': metadataComp.getAttribute('bom-ref') || '' } }
    : {}

  const dependenciesNode = directChild(bom, 'dependencies')
  const dependencyNodes = dependenciesNode
    ? Array.from(dependenciesNode.childNodes || []).filter(n => n?.nodeType === 1 && n.localName === 'dependency')
    : []
  const dependencies = dependencyNodes
    .map(d => ({
      ref: d.getAttribute('ref') || '',
      dependsOn: Array.from(d.childNodes || [])
        .filter(ch => ch?.nodeType === 1 && ch.localName === 'dependency')
        .map(ch => ch.getAttribute('ref') || '')
        .filter(Boolean),
    }))
    .filter(d => d.ref)

  return parseCycloneDxObject({
    bomFormat: 'CycloneDX',
    specVersion,
    metadata,
    components,
    dependencies,
  })
}


export function parseSbom(text) {
  let j
  try { j = JSON.parse(text) } catch { return parseCycloneDxXml(text) }
  try {
    if (looksLikeTrivyReport(j)) return parseTrivyReport(j)
    if (looksLikeGrypeReport(j)) return parseGrypeReport(j)
    if (looksLikeWolfeeCliReport(j)) return parseWolfeeCliReport(j)
    if (j.bomFormat === 'CycloneDX' || j.components) {
      return parseCycloneDxObject(j)
    }

    if (j.spdxVersion || j.packages) {
      const spdxFmt = `SPDX ${j.spdxVersion || '2.3'}`
      return {
        fmt: spdxFmt,
        scanner: spdxFmt,
        components:(j.packages || []).map(pkg => ({
          name: pkg.name,
          version: pkg.versionInfo,
          _sbomRel: 'direct',
          purl: pkg.externalRefs?.find(r => r.referenceType === 'purl')?.referenceLocator,
        })),
      }
    }

    return null
  } catch (e) {
    console.warn('[wolfee][parseSbom] parser error', e)
    return null
  }
}


export function sbomVulnsToFindings(vulns, sbomComponents) {
  if (!vulns?.length || !sbomComponents?.length) return []
  const byRef = new Map()
  const byPurl = new Map()
  for (const c of sbomComponents) {
    const ref = c['bom-ref'] || c._sbomRef || c.bomRef || c.bom_ref || ''
    if (ref) byRef.set(ref, c)
    const purl = c.purl || c.packageUrl || ''
    if (purl) byPurl.set(purl, c)
  }
  const findings = []
  for (const v of vulns) {
    if (!v) continue
    const id = v.id || v.ID || v.vulnId || ''
    if (!id) continue
    const affects = Array.isArray(v.affects) ? v.affects : []
    const refs = affects
      .map(a => (typeof a === 'string' ? a : (a.ref || a.Ref || '')))
      .filter(Boolean)
    if (!refs.length) continue
    for (const ref of refs) {
      const comp = byRef.get(ref) || byPurl.get(ref)
      const compPurl = comp?.purl || comp?.packageUrl || ref
      findings.push({
        componentPurl: compPurl,
        componentRelation: comp?._sbomRel || comp?.relation || 'direct',
        component: {
          name: comp?.name || '',
          version: comp?.version || '',
          purl: compPurl,
          bomRef: ref,
        },
        vulnerability: {
          vulnId: id,
          id,
          title: v.title || v.summary || v.description || v.detail || v.details || '',
          summary: v.summary || v.title || v.description || '',
          details: v.detail || v.details || v.description || v.summary || '',
          aliases: Array.isArray(v.aliases) ? v.aliases : [],
          severity: (v.severity || '').toUpperCase() || 'UNKNOWN',
          cvss: v.cvss && typeof v.cvss === 'object' ? v.cvss
              : (typeof v.cvss === 'number' && v.cvss > 0)
                ? { cvss3: { score: v.cvss, vector: v.cvssVector || '', severity: (v.severity || '').toUpperCase() } }
                : undefined,
          cvssV3: (typeof v.cvss === 'number' ? v.cvss : v.cvssV3) || 0,
          cvssV4: v.cvssV4 || 0,
          cvssV2: v.cvssV2 || 0,
          epssScore: v.epss ?? v.epssScore ?? 0,
          epssPercentile: v.epssPercentile ?? 0,
          fix: (Array.isArray(v.fixed) ? v.fixed[0] : v.fix) || '',
          fixedVersion: (Array.isArray(v.fixed) ? v.fixed[0] : v.fixedVersion || v.fix) || '',
          fixAvailable: !!(Array.isArray(v.fixed) ? v.fixed.length : (v.fix || v.fixAvailable)),
          inKev: v.inKev === true || v.kev === true,
          reachable: v.reachable || '',
          callSite: v.callSite || '',
          callLine: v.callLine || '',
          references: Array.isArray(v.references) ? v.references : [],
          refs: [
            ...(Array.isArray(v.refs) ? v.refs : []),
            ...(Array.isArray(v.references) ? v.references : []),
            ...(v.reference && typeof v.reference === 'string' ? [v.reference] : []),
          ].filter((x, i, a) => x && a.indexOf(x) === i),
        },
      })
    }
  }
  return findings
}

export function enrichComponentsFromSbom(backendComps, sbomComps) {
  if (!sbomComps?.length) return backendComps || []
  const sbomByPurl = new Map()
  const sbomByNameVer = new Map()
  for (const c of sbomComps) {
    const purl = c.purl || c.packageUrl || ''
    if (purl) sbomByPurl.set(purl, c)
    const ver = String(c.version || '').replace(/^v/i, '').toLowerCase()
    if (c.name) sbomByNameVer.set(`${c.name.toLowerCase()}@${ver}`, c)
  }
  const FIELDS = ['packageUsage', 'importSite', 'importLine', 'occurrences', 'introducedBy', 'reachable']
  return (backendComps || []).map(bc => {
    const purl = bc.purl || bc.packageUrl || ''
    const ver = String(bc.version || '').replace(/^v/i, '').toLowerCase()
    const sc = sbomByPurl.get(purl) || sbomByNameVer.get(`${(bc.name || '').toLowerCase()}@${ver}`)
    if (!sc) return bc
    const enriched = { ...bc }
    for (const f of FIELDS) {
      if (!enriched[f] && sc[f]) enriched[f] = sc[f]
    }
    return enriched
  })
}

export function sbomFromComponents(components, edges = []) {
  if (!Array.isArray(components) || components.length === 0) return null
  // The API never returns bom-ref, so purl is the identity the graph is keyed
  // by — component_edges stores parent/child as purls too.
  const refOf = c => c.bomRef || c.bom_ref || c.purl || c.packageUrl || `${c.name}@${c.version || ''}`
  const normalized = components.map(c => ({
    name: c.name,
    version: c.version || '',
    purl: c.purl || c.packageUrl || '',
    ['bom-ref']: refOf(c),
    _sbomRel: (c.relation || 'unknown').toLowerCase(),
    _sbomRef: refOf(c),
  }))

  const sbomDeps = {}
  const children = new Set()
  const parents = new Set()
  for (const e of (Array.isArray(edges) ? edges : [])) {
    const parent = e?.parentPurl || e?.ParentPurl || ''
    const child = e?.childPurl || e?.ChildPurl || ''
    if (!parent || !child || parent === child) continue
    if (!sbomDeps[parent]) sbomDeps[parent] = []
    if (!sbomDeps[parent].includes(child)) sbomDeps[parent].push(child)
    parents.add(parent)
    children.add(child)
  }
  const sbomRoots = [...parents].filter(ref => !children.has(ref))

  return {
    fmt: 'CycloneDX (restored from scanner data)',
    totalComponents: normalized.length,
    components: normalized,
    scanComponents: normalized.filter(c => c._sbomRel === 'direct'),
    sbomDeps,
    sbomRoots,
  }
}
