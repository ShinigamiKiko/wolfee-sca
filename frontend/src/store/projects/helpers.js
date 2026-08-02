export function formatScanAt(d) {
  if (!(d instanceof Date)) d = new Date(d || 0)
  if (Number.isNaN(d.getTime())) return ''
  const pad = n => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}  ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`
}

export function uid() { return Date.now().toString(36) + Math.random().toString(36).slice(2, 7) }

export function slugify(name) {
  return name.trim().toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    || uid()
}

export function uniqueSlug(base, existing) {
  const ids = new Set(existing.map(p => p.id))
  if (!ids.has(base)) return base
  for (let i = 2; i < 1000; i++) {
    const candidate = `${base}-${i}`
    if (!ids.has(candidate)) return candidate
  }
  return `${base}-${uid()}`
}

export function apiToLocal(ap) {
  return makeLocal(ap.slug || ap.uuid, ap.name, ap.uuid)
}

export function makeLocal(id, name, uuid) {
  return {
    id, name,
    _uuid: uuid || id,
    fmt: 'No SBOM', pkgs: 0,
    st: 'idle', sat: null, s: null, t: null,
    poc: false, tox: false,
    components: null, scanResults: null,
    scanComponents: null, sbomDeps: null, sbomRoots: null,
    scans: [], activeScan: -1,
    importSummary: null,
  }
}

export function normSeverity(v) {
  const s = (v?.severity || '').toString().trim().toUpperCase()
  if (['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].includes(s)) return s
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

export function pickCve(v) {
  const cve = v?.cve || v?.CVE || ''
  if (cve?.startsWith?.('CVE-')) return cve
  const aliases = v?.aliases || v?.Aliases
  if (Array.isArray(aliases)) {
    const c = aliases.find(a => typeof a === 'string' && a.startsWith('CVE-'))
    if (c) return c
  }
  const id = v?.id || v?.ID || ''
  if (typeof id === 'string' && id.startsWith('CVE-')) return id
  return ''
}

export function pickGhsa(v) {
  const ghsa = v?.ghsa || v?.GHSA || ''
  if (ghsa?.startsWith?.('GHSA-')) return ghsa
  const aliases = v?.aliases || v?.Aliases
  if (Array.isArray(aliases)) {
    const g = aliases.find(a => typeof a === 'string' && a.startsWith('GHSA-'))
    if (g) return g
  }
  const id = v?.id || v?.ID || ''
  if (typeof id === 'string' && id.startsWith('GHSA-')) return id
  return ''
}

function pickByPrefix(candidates, prefix) {
  for (const raw of (candidates || [])) {
    if (typeof raw !== 'string') continue
    const id = raw.trim()
    if (!id) continue
    if (id.toUpperCase().startsWith(prefix)) return id
  }
  return ''
}

function uniqStrings(items) {
  const out = []
  const seen = new Set()
  for (const x of (items || [])) {
    if (typeof x !== 'string') continue
    const v = x.trim()
    if (!v || seen.has(v)) continue
    seen.add(v)
    out.push(v)
  }
  return out
}

function asStringArray(values) {
  const out = []
  for (const item of (Array.isArray(values) ? values : [])) {
    if (typeof item === 'string') {
      const v = item.trim()
      if (v) out.push(v)
      continue
    }
    if (item && typeof item === 'object') {
      const url = typeof item.url === 'string' ? item.url.trim() : ''
      if (url) out.push(url)
    }
  }
  return out
}

function toNum(v, fallback = 0) {
  if (typeof v === 'number' && Number.isFinite(v)) return v
  if (typeof v === 'string' && v.trim() !== '') {
    const n = Number(v)
    if (Number.isFinite(n)) return n
  }
  return fallback
}

function pickEpss(v) {
  const raw = v?.epssScore ?? v?.epss ?? v?.EPSS ?? v?.epss?.epss ?? v?.epss?.score ?? v?.EPSS?.epss ?? v?.EPSS?.score
  return toNum(raw, 0)
}

function pickEpssPercentile(v) {
  const raw = v?.epssPercentile ?? v?.EPSSPercentile ?? v?.epss?.percentile ?? v?.EPSS?.percentile
  return toNum(raw, 0)
}

export function normalizeFindingVuln(v, attribution) {
  const vulnId = v?.vulnId || v?.id || v?.uuid || ''
  const altId = attribution?.alternateIdentifier || attribution?.AlternateIdentifier || ''
  const aliases = uniqStrings([...(Array.isArray(v?.aliases) ? v.aliases : []), ...(Array.isArray(v?.Aliases) ? v.Aliases : [])])
  const cve = pickByPrefix([v?.cve, v?.CVE, vulnId, altId, ...aliases], 'CVE-')
  const ghsa = pickByPrefix([v?.ghsa, v?.GHSA, vulnId, altId, ...aliases], 'GHSA-')
  const malwareId = pickByPrefix([v?.malwareId, v?.MalwareId, v?.malwareID, v?.MalwareID, v?.malwareRef, vulnId, altId, ...aliases], 'MAL-')
  const refs = uniqStrings([
    ...asStringArray(v?.references),
    ...asStringArray(v?.refs),
    ...asStringArray(v?.References),
  ])
  const rawPocs = Array.isArray(v?.pocs) ? v.pocs
                 : Array.isArray(v?.PoCs) ? v.PoCs
                 : Array.isArray(v?.pocUrls) ? v.pocUrls
                 : Array.isArray(v?.PoCURLs) ? v.PoCURLs
                 : []
  const seenPoc = new Set()
  const pocs = []
  for (const item of rawPocs) {
    if (!item) continue
    const url = (typeof item === 'string' ? item : item.url || item.URL || '').trim()
    if (!url || url === '#' || seenPoc.has(url)) continue
    seenPoc.add(url)
    const name = (typeof item === 'string' ? '' : item.name || item.Name || '').trim() || url
    const stars = typeof item === 'object' ? (item.stars ?? item.Stars ?? 0) : 0
    pocs.push({ url, name, stars })
  }

  return {
    id: cve || ghsa || malwareId || vulnId || altId,
    cve,
    ghsa,
    malwareId,
    aliases: uniqStrings([...(cve ? [cve] : []), ...(ghsa ? [ghsa] : []), ...(malwareId ? [malwareId] : []), ...aliases]),
    refs,
    pocs,
    epssScore: pickEpss(v),
    epssPercentile: pickEpssPercentile(v),
    hasEpss: [
      v?.epssScore, v?.epss, v?.EPSS, v?.epssPercentile, v?.EPSSPercentile,
      v?.epss?.epss, v?.epss?.score, v?.epss?.percentile,
      v?.EPSS?.epss, v?.EPSS?.score, v?.EPSS?.percentile,
    ].some(x => x !== undefined && x !== null && x !== ''),
  }
}

export function normalizeVuln(v) {
  const rawPocs = Array.isArray(v?.pocs) ? v.pocs
                : Array.isArray(v?.PoCs) ? v.PoCs
                : Array.isArray(v?.pocUrls) ? v.pocUrls
                : Array.isArray(v?.PoCURLs) ? v.PoCURLs
                : []
  const seenPoc = new Set()
  const pocs = []
  for (const item of rawPocs) {
    if (!item) continue
    const url = (typeof item === 'string' ? item : item.url || item.URL || '').trim()
    if (!url || url === '#' || seenPoc.has(url)) continue
    seenPoc.add(url)
    const name = (typeof item === 'string' ? '' : item.name || item.Name || '').trim() || url
    const stars = typeof item === 'object' ? (item.stars ?? item.Stars ?? 0) : 0
    pocs.push({ url, name, stars })
  }
  return {
    ...v,
    id: v?.id || v?.ID || '',
    cve: pickCve(v),
    ghsa: pickGhsa(v),
    malwareRef: pickByPrefix([v?.malwareRef, v?.malwareId, v?.MalwareId, v?.malwareID, v?.MalwareID, v?.id, v?.ID], 'MAL-') || v?.malwareRef || '',
    severity: v?.severity || v?.Severity || '',
    fromGrype: v?.fromGrype === true || v?.FromGrype === true,
    aliases: Array.isArray(v?.aliases) ? v.aliases : (Array.isArray(v?.Aliases) ? v.Aliases : []),
    pocs,
  }
}

export function sameVuln(a, b) {
  if (!a || !b) return false
  const aCve = pickCve(a)
  const bCve = pickCve(b)
  if (aCve && bCve && aCve === bCve) return true
  const aGhsa = pickGhsa(a)
  const bGhsa = pickGhsa(b)
  if (aGhsa && bGhsa && aGhsa === bGhsa) return true
  const aids = new Set([a?.id, ...(a?.aliases || [])].filter(Boolean).map(x => String(x).toUpperCase()))
  const bids = [b?.id, ...(b?.aliases || [])].filter(Boolean).map(x => String(x).toUpperCase())
  return bids.some(id => aids.has(id))
}

export function mergeVuln(base, extra) {
  const merged = { ...base }
  merged.id = pickCve(extra) || pickGhsa(extra) || pickCve(base) || pickGhsa(base) || extra.id || base.id || ''
  merged.cve = pickCve(extra) || pickCve(base) || ''
  merged.ghsa = pickGhsa(extra) || pickGhsa(base) || ''
  const knownSevs = ['CRITICAL','HIGH','MEDIUM','LOW']
  if (!knownSevs.includes((merged.severity || '').toUpperCase()) && knownSevs.includes((extra.severity || '').toUpperCase())) merged.severity = extra.severity
  if ((!merged.cvss || !(merged.cvss?.cvss3?.score > 0 || merged.cvss?.cvss4?.score > 0 || merged.cvss?.cvss2?.score > 0)) && extra.cvss) merged.cvss = extra.cvss
  if (!(merged.epssScore > 0) && extra.epssScore > 0) merged.epssScore = extra.epssScore
  if (!(merged.epssPercentile > 0) && extra.epssPercentile > 0) merged.epssPercentile = extra.epssPercentile
  if ((!merged.epss || merged.epss.epss <= 0) && extra.epss) merged.epss = extra.epss
  if ((!merged.fix || merged.fix === '') && extra.fix) merged.fix = extra.fix
  if ((!merged.fixedVersion || merged.fixedVersion === '') && extra.fixedVersion) {
    merged.fixedVersion = extra.fixedVersion
    merged.fixAvailable = !!extra.fixAvailable
  }
  if (!merged.fixAvailable && extra.fixAvailable) merged.fixAvailable = true
  if (!merged.inKev && extra.inKev) merged.inKev = true
  if ((!merged.details || merged.details === '') && extra.details) merged.details = extra.details
  if ((!merged.summary || merged.summary === '') && extra.summary) merged.summary = extra.summary
  const aliases = new Set([...(merged.aliases || []), ...(extra.aliases || [])].filter(Boolean))
  if (merged.cve) aliases.add(merged.cve)
  if (merged.ghsa) aliases.add(merged.ghsa)
  merged.aliases = Array.from(aliases)
  const refs = new Set([...(merged.refs || []), ...(extra.refs || [])].filter(Boolean))
  merged.refs = Array.from(refs)
  const pocs = [...(merged.pocs || []), ...(extra.pocs || [])]
  const seenPoc = new Set()
  merged.pocs = pocs.filter(p => {
    const u = p?.url || ''
    if (!u || seenPoc.has(u)) return false
    seenPoc.add(u)
    return true
  })
  merged.fromGrype = merged.fromGrype || extra.fromGrype
  if (!merged.reachable && extra.reachable) merged.reachable = extra.reachable
  if (!merged.callSite && extra.callSite) merged.callSite = extra.callSite
  if (!merged.callLine && extra.callLine) merged.callLine = extra.callLine
  return merged
}

export function vulnIdentity(v) {
  if (!v) return ''
  if (v.cve) return v.cve
  if (v.id) return v.id
  if (Array.isArray(v.aliases)) {
    const alias = v.aliases.find(a => typeof a === 'string' && a.trim())
    if (alias) return alias
  }
  if (v.summary) return `summary:${v.summary}`
  return ''
}

function parseComparableVersion(raw) {
  let value = String(raw || '').trim()
  if (/^v/i.test(value)) value = value.slice(1)
  value = value.split('+', 1)[0]
  const [core, pre = ''] = value.split('-', 2)
  const numbers = core.split('.')
  if (numbers.length < 1 || numbers.length > 3 || numbers.some(part => !/^\d+$/.test(part))) return null
  const result = numbers.map(Number)
  while (result.length < 3) result.push(0)
  return { numbers: result, pre: pre ? pre.split('.') : [] }
}

export function isVersionAtLeast(version, minimum) {
  const current = parseComparableVersion(version)
  const target = parseComparableVersion(minimum)
  if (!current || !target) return false
  for (let i = 0; i < 3; i++) {
    if (current.numbers[i] !== target.numbers[i]) return current.numbers[i] > target.numbers[i]
  }
  if (!current.pre.length && !target.pre.length) return true
  if (!current.pre.length) return true
  if (!target.pre.length) return false
  for (let i = 0; i < Math.max(current.pre.length, target.pre.length); i++) {
    if (i >= current.pre.length) return false
    if (i >= target.pre.length) return true
    const a = current.pre[i]
    const b = target.pre[i]
    if (a === b) continue
    const an = /^\d+$/.test(a)
    const bn = /^\d+$/.test(b)
    if (an && bn) return Number(a) > Number(b)
    if (an !== bn) return !an
    return a > b
  }
  return true
}

export function normalizeDep(raw) {
  return {
    name: raw?.name || raw?.Name || '',
    version: raw?.version || raw?.Version || '',
    purl: raw?.purl || raw?.Purl || raw?.PURL || '',
    bomRef: raw?.bomRef || raw?.bom_ref || raw?.['bom-ref'] || '',
    system: raw?.system || raw?.System || '',
    relation: (raw?.relation || raw?.Relation || '').toUpperCase(),
    parents: Array.isArray(raw?.parents) ? raw.parents : (Array.isArray(raw?.Parents) ? raw.Parents : []),
    vulns: Array.isArray(raw?.vulns) ? raw.vulns : (Array.isArray(raw?.Vulns) ? raw.Vulns : []),
    toxic: raw?.toxic || raw?.Toxic,
    topSeverity: raw?.topSeverity || raw?.TopSeverity || '',
    counts: raw?.counts || raw?.Counts || {},
    vulnCount: raw?.vulnCount || raw?.VulnCount || 0,
  }
}

export function sbomFromComponents(components) {
  if (!Array.isArray(components) || components.length === 0) return null
  const normalized = components
    .filter(c => c && c.name)
    .map(c => ({
      name: c.name,
      version: c.version || '',
      purl: c.purl || c.packageUrl || '',
      ['bom-ref']: c.bomRef || c.bom_ref || '',
      _sbomRel: (c.relation || 'unknown').toLowerCase(),
      _sbomRef: c.bomRef || '',
    }))
  return {
    fmt: 'CycloneDX (restored from scanner data)',
    totalComponents: normalized.length,
    components: normalized,
    scanComponents: normalized.filter(c => c._sbomRel === 'direct'),
    sbomDeps: {},
    sbomRoots: [],
  }
}
