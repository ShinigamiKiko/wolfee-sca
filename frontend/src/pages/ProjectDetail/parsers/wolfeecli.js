
export function looksLikeWolfeeCliReport(j) {
  return !!(j && typeof j === 'object' && j.generator === 'wolfee-cli')
}

export function parseWolfeeCliReport(j) {
  const tools = j.document?.metadata?.tools?.components || []
  const wolfeeTool = tools.find(t => String(t.name || '').toLowerCase() === 'wolfee')
                  || tools.find(t => t?.name)
  const toolName = wolfeeTool ? String(wolfeeTool.name || '').toLowerCase() : 'wolfee-cli'
  const toolVer = wolfeeTool?.version ? ` ${String(wolfeeTool.version).replace(/^v/i, '')}` : ''
  const scanner = `${toolName}${toolVer}`
  const fmt = `Wolfee-cli${toolVer}`

  const rawComps = Array.isArray(j.components) ? j.components : []
  const deps = Array.isArray(j.dependencies) ? j.dependencies : []
  const rootRef = j.document?.metadata?.component?.['bom-ref'] || null

  const depMap = new Map(deps.map(d => [d.ref, d.dependsOn || []]))

  const directRefs = new Set()
  if (rootRef && depMap.get(rootRef)) {
    for (const r of depMap.get(rootRef)) directRefs.add(r)
  }
  if (!directRefs.size) {
    const allDO = new Set(deps.flatMap(d => d.dependsOn || []))
    for (const d of deps) {
      if (d.ref && !allDO.has(d.ref) && d.ref !== rootRef) directRefs.add(d.ref)
    }
    for (const c of rawComps) {
      if (c?.scope === 'required' && c['bom-ref']) directRefs.add(c['bom-ref'])
    }
  }

  const relMap = new Map([...directRefs].map(r => [r, 'direct']))
  const q = [...directRefs]
  while (q.length) {
    const cur = q.shift()
    for (const child of (depMap.get(cur) || [])) {
      if (!relMap.has(child)) { relMap.set(child, 'transitive'); q.push(child) }
    }
  }

  const sbomVulns = []
  const components = rawComps.map(c => {
    const ref = c['bom-ref'] || c.purl || ''
    const rel = relMap.get(ref) || (c.scope === 'required' ? 'direct' : 'transitive')

    for (const v of (Array.isArray(c.vulnerabilities) ? c.vulnerabilities : [])) {
      if (!v) continue
      const fixed = Array.isArray(v.fixed) ? v.fixed : (v.fix ? [String(v.fix)] : [])
      sbomVulns.push({
        id: v.id || '',
        aliases: Array.isArray(v.aliases) ? v.aliases : [],
        title: v.title || v.summary || '',
        summary: v.summary || v.title || '',
        description: v.description || '',
        severity: String(v.severity || '').toUpperCase(),
        cvss: typeof v.cvss === 'number' ? v.cvss : 0,
        cvssV3: typeof v.cvss === 'number' ? v.cvss : 0,
        cvssV2: 0,
        cvssV4: 0,
        cvssVector: v.cvssVector || '',
        epss: v.epss ?? 0,
        epssPercentile: v.epssPercentile ?? 0,
        fixed,
        fix: fixed.join(', '),
        fixedVersion: fixed[0] || '',
        fixAvailable: fixed.length > 0,
        inKev: v.inKev === true,
        reachable: v.reachable || '',
        callSite: v.callSite || '',
        callLine: v.callLine || '',
        references: v.reference ? [v.reference] : [],
        affects: [{ ref }],
      })
    }

    return {
      'bom-ref': ref,
      _sbomRef: ref,
      _sbomRel: rel,
      type: 'library',
      name: (c.name || '').trim(),
      version: (c.version || '').trim(),
      purl: c.purl || '',
      licenses: c.licenses || [],
      packageUsage: c.packageUsage || '',
      reachable: c.reachable || '',
      importSite: c.importSite || '',
      importLine: c.importLine || '',
      occurrences: Array.isArray(c.occurrences) ? c.occurrences : [],
      introducedBy: c.introducedBy || '',
    }
  })

  const sbomDeps = {}
  for (const [ref, children] of depMap) {
    if (children.length) sbomDeps[ref] = children
  }

  return {
    scanner,
    fmt,
    components,
    scanComponents: components.filter(c => c._sbomRel === 'direct'),
    sbomDeps,
    sbomRoots: rootRef ? [rootRef] : [...directRefs],
    sbomVulns,
    totalComponents: components.length,
  }
}
