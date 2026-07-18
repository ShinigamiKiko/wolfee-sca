
const SEV_SET = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNKNOWN']

export const normSev = (s) => {
  const u = (s || '').toString().trim().toUpperCase()
  if (SEV_SET.includes(u)) return u
  if (u === 'NEGLIGIBLE' || u === 'INFO' || u === 'INFORMATIONAL') return 'LOW'
  return 'UNKNOWN'
}

export const SEV_COLORS = {
  CRITICAL: '#e0284a',
  HIGH:     '#d45a0a',
  MEDIUM:   '#b88a00',
  LOW:      '#1a5fff',
  UNKNOWN:  '#94aac0',
}

export const SEV_BG = {
  CRITICAL: 'rgba(224,40,74,.08)',
  HIGH:     'rgba(212,90,10,.08)',
  MEDIUM:   'rgba(184,138,0,.07)',
  LOW:      'rgba(26,95,255,.08)',
  UNKNOWN:  'rgba(148,170,192,.1)',
}

const cveFromId = (id) => {
  if (!id) return ''
  const m = id.toString().match(/CVE-\d{4}-\d{4,}/i)
  return m ? m[0].toUpperCase() : ''
}

export const extractPocs = (v) => {
  const raw = Array.isArray(v?.pocs)    ? v.pocs
            : Array.isArray(v?.PoCs)    ? v.PoCs
            : Array.isArray(v?.pocUrls) ? v.pocUrls
            : Array.isArray(v?.PoCURLs) ? v.PoCURLs
            : []
  const seen = new Set()
  const out  = []
  for (const item of raw) {
    if (!item) continue
    const url = (typeof item === 'string' ? item : item.url || item.URL || '').trim()
    if (!url || url === '#' || seen.has(url)) continue
    seen.add(url)
    const name  = (typeof item === 'string' ? '' : item.name || item.Name || '').trim() || url
    const stars = typeof item === 'object' ? (Number(item.stars ?? item.Stars ?? 0) || 0) : 0
    out.push({ url, name, stars })
  }
  return out
}

export const extractLicenses = (c) => {
  if (!c || typeof c !== 'object') return []
  const set = new Set()
  const push = (s) => {
    if (typeof s !== 'string') return
    const t = s.trim()
    if (!t || t.toUpperCase() === 'NOASSERTION' || t.toUpperCase() === 'NONE') return
    set.add(t)
  }
  if (Array.isArray(c.licenses)) {
    for (const l of c.licenses) {
      if (typeof l === 'string') push(l)
      else if (l && typeof l === 'object') {
        push(l?.license?.id)
        push(l?.license?.name)
        push(l?.expression)
        push(l?.id)
        push(l?.name)
        push(l?.value)
      }
    }
  }
  push(c.license)
  push(c.licenseConcluded)
  push(c.licenseDeclared)
  if (Array.isArray(c.properties)) {
    for (const p of c.properties) {
      if (!p || typeof p !== 'object') continue
      const n = String(p.name || '').toLowerCase()
      if (!n) continue
      if (n === 'license' || n === 'licenses' ||
          n === 'license-concluded' || n === 'license-declared' ||
          n.endsWith(':license') || n.endsWith(':licenses') ||
          n.includes('license:')) {
        if (Array.isArray(p.value)) p.value.forEach(push)
        else push(p.value)
      }
    }
  }
  return [...set]
}

function parseTrivy(json) {
  const image = json.ArtifactName || json.artifactName || ''
  const scannedAt = json.CreatedAt || json.createdAt || new Date().toISOString()
  const out = []
  const results = json.Results || json.results || []
  const licenseMap = {}
  for (const r of results) {
    const packages = r.Packages || r.packages || []
    for (const p of packages) {
      const lic = extractLicenses(p)
      if (!lic.length) continue
      const key = `${p.Name || p.name || ''}@${p.Version || p.version || ''}`
      licenseMap[key] = Array.from(new Set([...(licenseMap[key] || []), ...lic]))
    }
  }
  for (const r of results) {
    const vulns = r.Vulnerabilities || r.vulnerabilities || []
    for (const v of vulns) {
      const id = v.VulnerabilityID || v.vulnerabilityID || v.ID || ''
      const cvssMap = v.CVSS || v.cvss || {}
      let score = 0
      let vector = ''
      for (const k of Object.keys(cvssMap)) {
        const s = cvssMap[k]?.V3Score ?? cvssMap[k]?.v3Score ?? cvssMap[k]?.Score
        if (typeof s === 'number' && s > score) {
          score = s
          vector = cvssMap[k]?.V3Vector || cvssMap[k]?.v3Vector || cvssMap[k]?.Vector || ''
        }
      }
      const fixed = v.FixedVersion ? v.FixedVersion.split(',').map(x => x.trim()) : []
      const pkgName = v.PkgName || v.pkgName || ''
      const pkgVersion = v.InstalledVersion || v.installedVersion || ''
      out.push({
        id,
        cve: cveFromId(id),
        severity: normSev(v.Severity),
        cvss: score || null,
        cvssVector: vector || '',
        summary: v.Description || v.Title || '',
        fixed,
        reference: v.PrimaryURL || (Array.isArray(v.References) ? v.References[0] : '') || '',
        inKev: false,
        epss: null,
        epssPercentile: null,
        pkgName,
        pkgVersion,
        purl: v.PkgIdentifier?.PURL || v.pkgIdentifier?.purl || '',
        severitySource: v.SeveritySource || v.severitySource || '',
        licenses: licenseMap[`${pkgName}@${pkgVersion}`] || [],
        pocs: extractPocs(v),
        layerDigest: '',
        layerCreatedBy: '',
        pkgType: '',
      })
    }
  }
  return { image, scannedAt, scanner: 'trivy', vulnerabilities: out }
}

function parseGrype(json) {
  const target = json.source?.target || {}
  const image = target.userInput || target.imageID || target.repoTags?.[0] || ''
  const scannedAt = json.descriptor?.timestamp || new Date().toISOString()
  const out = []
  for (const m of (json.matches || [])) {
    const v = m.vulnerability || {}
    const a = m.artifact || {}
    const id = v.id || ''
    out.push({
      id,
      cve: cveFromId(id),
      severity: normSev(v.severity),
      cvss: v.cvss?.[0]?.metrics?.baseScore ?? null,
      cvssVector: v.cvss?.[0]?.vector || '',
      summary: v.description || '',
      fixed: v.fix?.versions || [],
      reference: v.dataSource || v.urls?.[0] || '',
      inKev: !!v.kev,
      epss: v.epss?.[0]?.epss ?? null,
      epssPercentile: v.epss?.[0]?.percentile ?? null,
      pkgName: a.name || '',
      pkgVersion: a.version || '',
      purl: a.purl || '',
      severitySource: '',
      licenses: extractLicenses(a),
      pocs: extractPocs(v),
      layerDigest: '',
      layerCreatedBy: '',
      pkgType: '',
    })
  }
  return { image, scannedAt, scanner: 'grype', vulnerabilities: out }
}

const safeDecode = (s) => {
  if (typeof s !== 'string') return ''
  try { return decodeURIComponent(s) } catch { return s }
}

function parseWolfee(json) {
  let image = (typeof json.source === 'string' ? json.source : '') || ''
  image = image.replace(/^(?:image|container|oci):/i, '')
  const scannedAt = json.generatedAt || json.scannedAt || json.timestamp || new Date().toISOString()

  const out = []
  for (const c of (json.components || [])) {
    const pkgName = c.name || c.pkgName || ''
    const pkgVersion = safeDecode(c.version || '')
    const purl = c.purl || ''
    const licenses = extractLicenses(c)
    const vulns = c.vulnerabilities || c.vulns || []
    if (vulns.length === 0) continue
    for (const v of vulns) {
      const id = v.id || v.cve || ''
      out.push({
        id,
        cve: v.cve || cveFromId(id),
        severity: normSev(v.severity),
        cvss: typeof v.cvss === 'number' ? v.cvss : (v.cvss?.score ?? v.cvssScore ?? null),
        cvssVector: v.cvssVector || v.cvssV3Vector || v.cvss?.vector || '',
        summary: v.summary || v.description || '',
        fixed: Array.isArray(v.fixed) ? v.fixed : (v.fix ? [v.fix] : []),
        reference: v.reference || v.url || (Array.isArray(v.references) ? v.references[0] : '') || '',
        inKev: !!v.inKev,
        epss: typeof v.epss === 'number' ? v.epss : null,
        epssPercentile: typeof v.epssPercentile === 'number' ? v.epssPercentile : null,
        pkgName,
        pkgVersion,
        purl,
        severitySource: v.severitySource || '',
        licenses,
        pocs: extractPocs(v),
        layerDigest: c.layerDigest || '',
        layerCreatedBy: c.layerCreatedBy || '',
        pkgType: c.type || '',
      })
    }
  }
  return { image, scannedAt, scanner: 'wolfee', vulnerabilities: out }
}

function parseGeneric(json) {
  const image =
    json.image ||
    json.imageName ||
    json.target ||
    [json.name, json.tag].filter(Boolean).join(':') ||
    ''
  const scannedAt = json.scannedAt || json.timestamp || json.date || new Date().toISOString()

  let raws = []
  if (Array.isArray(json.vulnerabilities)) raws = json.vulnerabilities
  else if (Array.isArray(json.findings)) raws = json.findings
  else if (Array.isArray(json.results)) raws = json.results
  else if (Array.isArray(json.packages)) {
    for (const p of json.packages) {
      const pkgName = p.name || p.pkgName || ''
      const pkgVersion = p.version || ''
      for (const v of (p.vulnerabilities || p.vulns || [])) {
        raws.push({ ...v, pkgName: v.pkgName || pkgName, pkgVersion: v.pkgVersion || pkgVersion })
      }
    }
  } else {
    return null
  }

  const out = raws.map(v => {
    const id = v.id || v.cve || ''
    return {
      id,
      cve: v.cve || cveFromId(id),
      severity: normSev(v.severity),
      cvss: typeof v.cvss === 'number' ? v.cvss : (v.cvss?.score ?? v.cvssScore ?? null),
      cvssVector: v.cvssVector || v.cvssV3Vector || v.cvss?.vector || '',
      summary: v.summary || v.description || '',
      fixed: Array.isArray(v.fixed) ? v.fixed : (v.fix ? [v.fix] : []),
      reference: v.reference || v.url || (Array.isArray(v.references) ? v.references[0] : '') || '',
      inKev: !!v.inKev,
      epss: typeof v.epss === 'number' ? v.epss : null,
      epssPercentile: typeof v.epssPercentile === 'number' ? v.epssPercentile : null,
      pkgName: v.pkgName || v.package || '',
      pkgVersion: v.pkgVersion || v.version || '',
      purl: v.purl || '',
      severitySource: v.severitySource || '',
      licenses: extractLicenses(v),
      pocs: extractPocs(v),
      layerDigest: '',
      layerCreatedBy: '',
      pkgType: '',
    }
  })
  return { image, scannedAt, scanner: 'generic', vulnerabilities: out }
}

export function parseImageReport(text) {
  let json
  try { json = JSON.parse(text) } catch { return null }
  if (!json || typeof json !== 'object') return null

  if (Array.isArray(json.Results) ||
      (Array.isArray(json.results) && (json.ArtifactName || json.artifactName))) {
    return parseTrivy(json)
  }
  if (Array.isArray(json.matches)) {
    return parseGrype(json)
  }
  if (Array.isArray(json.components) && (typeof json.source === 'string' || json.totals)) {
    return parseWolfee(json)
  }
  return parseGeneric(json)
}

export function summarizeSeverities(vulns = []) {
  const s = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0 }
  for (const v of vulns) s[v.severity] = (s[v.severity] || 0) + 1
  s.ALL = vulns.length
  return s
}
