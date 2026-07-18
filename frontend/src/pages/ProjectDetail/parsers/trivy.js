
export function looksLikeTrivyReport(j) {
  if (!j || typeof j !== 'object') return false
  if (typeof j.SchemaVersion !== 'number') return false
  return !!(j.Trivy || j.ArtifactType)
}

function normPurl(purl, fallbackVersion) {
  purl = (purl || '').trim()
  if (!purl) return ''
  if (purl.includes('@')) return purl
  const v = (fallbackVersion || '').trim()
  return v ? `${purl}@${v}` : purl
}

function purlVersion(purl) {
  const at = (purl || '').lastIndexOf('@')
  return at > 0 ? purl.slice(at + 1) : ''
}

function pkgRef(p) {
  const id = (p.ID || '').trim()
  if (id) return id
  if (p.Name && p.Version) return `${p.Name}@${p.Version}`
  return (p.Identifier?.PURL || '').trim()
}

function vulnRef(v) {
  const id = (v.PkgID || '').trim()
  if (id) return id
  if (v.PkgName && v.InstalledVersion) return `${v.PkgName}@${v.InstalledVersion}`
  return (v.PkgIdentifier?.PURL || '').trim()
}

function pickCvss(cvssMap) {
  let bestV3 = 0, bestVec = '', bestV2 = 0, bestV4 = 0
  const preferred = ['nvd', 'ghsa', 'redhat', 'bitnami']
  if (!cvssMap || typeof cvssMap !== 'object') return { cvss: 0, cvssV3: 0, cvssV2: 0, cvssV4: 0, cvssVector: '' }
  if (cvssMap.nvd?.V3Score > 0) {
    bestV3 = cvssMap.nvd.V3Score
    bestVec = cvssMap.nvd.V3Vector || ''
  } else {
    for (const src of preferred) {
      if (cvssMap[src]?.V3Score > bestV3) {
        bestV3 = cvssMap[src].V3Score
        bestVec = cvssMap[src].V3Vector || ''
      }
    }
  }
  const hadPreferredV3 = bestV3 > 0
  for (const c of Object.values(cvssMap)) {
    if (!hadPreferredV3 && c?.V3Score > bestV3) { bestV3 = c.V3Score; bestVec = c.V3Vector || '' }
    if (c?.V2Score > bestV2) bestV2 = c.V2Score
    if (c?.V40Score > bestV4) bestV4 = c.V40Score
  }
  return { cvss: bestV3, cvssV3: bestV3, cvssV2: bestV2, cvssV4: bestV4, cvssVector: bestVec }
}

function vulnToInternal(v, ref) {
  const fixedRaw = (v.FixedVersion || '').trim()
  const fixed = fixedRaw ? fixedRaw.split(',').map(s => s.trim()).filter(Boolean) : []
  const aliases = (v.VendorIDs || []).map(a => String(a || '').trim()).filter(a => a && a !== v.VulnerabilityID)
  return {
    id: v.VulnerabilityID || '',
    aliases,
    title: (v.Title || '').trim(),
    summary: (v.Title || '').trim(),
    description: (v.Description || '').trim(),
    severity: String(v.Severity || '').toUpperCase(),
    ...pickCvss(v.CVSS),
    fixed,
    fix: fixedRaw,
    fixedVersion: fixed[0] || '',
    fixAvailable: fixed.length > 0,
    references: Array.isArray(v.References) ? v.References : [],
    publishedDate: v.PublishedDate || '',
    affects: [{ ref }],
  }
}

export function parseTrivyReport(j) {
  const trivyVer = (j.Trivy?.Version || '').replace(/^v/i, '')
  const scanner = `trivy${trivyVer ? ` ${trivyVer}` : ''}`

  const compByRef = new Map()
  const depsByRef = new Map()
  const rootChildren = new Set()
  const order = []
  const sbomVulns = []

  for (const res of (Array.isArray(j.Results) ? j.Results : [])) {
    for (const p of (res.Packages || [])) {
      const ref = pkgRef(p)
      if (!ref) continue
      let version = (p.Version || '').trim()
      if (!version) version = purlVersion(p.Identifier?.PURL)
      const purl = normPurl(p.Identifier?.PURL, version)
      const rel = String(p.Relationship || '').toLowerCase()
      const sbomRel = rel === 'root' || rel === 'direct' ? 'direct'
                    : rel === 'indirect' || rel === 'transitive' ? 'transitive'
                    : ''
      if (!compByRef.has(ref)) {
        compByRef.set(ref, {
          'bom-ref': ref, _sbomRef: ref,
          _sbomRel: sbomRel || 'unknown',
          type: 'library',
          name: (p.Name || '').trim(),
          version,
          purl,
          licenses: (p.Licenses || []).map(l => ({ license: { id: l } })),
        })
        order.push(ref)
      } else if (sbomRel === 'direct') {
        compByRef.get(ref)._sbomRel = 'direct'
      }
      if (sbomRel === 'direct') rootChildren.add(ref)
      if (!depsByRef.has(ref)) depsByRef.set(ref, new Set())
      for (const child of (p.DependsOn || [])) {
        const c = String(child || '').trim()
        if (c) depsByRef.get(ref).add(c)
      }
    }

    for (const v of (res.Vulnerabilities || [])) {
      const ref = vulnRef(v)
      if (!ref) continue
      if (!compByRef.has(ref)) {
        const version = (v.InstalledVersion || '').trim()
        compByRef.set(ref, {
          'bom-ref': ref, _sbomRef: ref, _sbomRel: 'direct',
          type: 'library',
          name: (v.PkgName || '').trim(),
          version,
          purl: normPurl(v.PkgIdentifier?.PURL, version),
        })
        order.push(ref)
        rootChildren.add(ref)
      }
      sbomVulns.push(vulnToInternal(v, ref))
    }
  }

  const components = order.map(r => compByRef.get(r))
  const sbomDeps = {}
  for (const [ref, deps] of depsByRef) {
    if (deps.size) sbomDeps[ref] = [...deps]
  }
  const sbomRoots = [...rootChildren]
  const scanComponents = components.filter(c => c._sbomRel === 'direct')

  return {
    scanner,
    fmt: `Trivy${trivyVer ? ` ${trivyVer}` : ''}`,
    components,
    scanComponents,
    sbomDeps,
    sbomRoots,
    sbomVulns,
    totalComponents: components.length,
  }
}
