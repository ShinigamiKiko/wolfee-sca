export function parsePurl(purl) {
  if (!purl) return null
  const m = purl.match(/^pkg:([^/]+)\/(.+)@([^?#]+)/)
  if (!m) return null
  const type    = m[1].toLowerCase()
  const rawName = m[2]
  const version = m[3]
  const typeMap = {
    npm:'NPM', maven:'MAVEN', pypi:'PYPI', gem:'RUBYGEMS',
    golang:'GO', cargo:'CARGO', nuget:'NUGET', composer:'PACKAGIST',
  }
  const system = typeMap[type]
  if (!system) return null
  let name = decodeURIComponent(rawName)
  if (type === 'maven' && name.includes('/')) name = name.replace('/', ':')
  return { system, name, version, purl }
}

function withBranch(url, branch) {
  if (!branch) return url
  return `${url}${url.includes('?') ? '&' : '?'}branch=${encodeURIComponent(branch)}`
}

export async function fetchProjectBranches(projectUuid, signal) {
  const res = await fetch(`/api/v1/project/${encodeURIComponent(projectUuid)}/branches`, { signal })
  if (!res.ok) {
    const err = await res.json().catch(() => ({}))
    const error = new Error(err.message || err.error || `HTTP ${res.status}`)
    error.status = res.status
    throw error
  }
  return res.json()
}

export async function fetchProjectGovernance(projectUuid, signal) {
  const res = await fetch(`/api/v1/project-governance/${encodeURIComponent(projectUuid)}`, { signal })
  if (!res.ok) {
    const err = await res.json().catch(() => ({}))
    throw new Error(err.message || err.error || `HTTP ${res.status}`)
  }
  return res.json()
}

export async function saveProjectGovernance(projectUuid, governance, signal) {
  const res = await fetch(`/api/v1/project-governance/${encodeURIComponent(projectUuid)}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(governance),
    signal,
  })
  if (!res.ok) {
    const err = await res.json().catch(() => ({}))
    throw new Error(err.message || err.error || `HTTP ${res.status}`)
  }
  return res.json()
}

export async function deleteProjectBranch(projectUuid, branch, signal) {
  const res = await fetch(`/api/v1/project-branch/${encodeURIComponent(projectUuid)}/${encodeURIComponent(branch)}`, {
    method: 'DELETE', signal,
  })
  if (!res.ok) {
    const err = await res.json().catch(() => ({}))
    throw new Error(err.message || err.error || `HTTP ${res.status}`)
  }
}

export async function scanPackage(name, system, version, signal) {
  const res = await fetch('/api/scan', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ name, system, version }),
    signal,
  })
  if (!res.ok) {
    const err = await res.json().catch(() => ({}))
    throw new Error(err.error || `HTTP ${res.status}`)
  }
  return res.json()
}

export async function uploadBom(projectUuid, bomFile, signal, branch) {
	const form = new FormData()
	form.append('project', projectUuid)
	if (branch) form.append('branch', branch)
  form.append('bom', bomFile)
  const res = await fetch('/api/v1/bom', { method: 'POST', body: form, signal })
  if (!res.ok) {
    const err = await res.json().catch(() => ({}))
    throw new Error(err.message || err.error || `HTTP ${res.status}`)
  }
  return res.json()
}

export async function waitForBomProcessing(token, signal, onTick, opts = {}) {
  const maxSec = opts.maxSec ?? 120
  const deadline = Date.now() + maxSec * 1000
  while (Date.now() < deadline) {
    if (signal?.aborted) throw new DOMException('Aborted', 'AbortError')
    await new Promise(r => setTimeout(r, 1500))
    const res = await fetch(`/api/v1/bom/token/${token}`, { signal })
    if (!res.ok) {
      if (res.status >= 400 && res.status < 500) {
        const err = await res.json().catch(() => ({}))
        throw new Error(err.error || err.message || `BOM processing failed: HTTP ${res.status}`)
      }
      continue
    }
    const data = await res.json()
    onTick?.()
    if (!data.processing) return data
  }
  throw new Error(`BOM processing timed out after ${maxSec}s`)
}

export async function fetchBom(projectUuid, signal, branch) {
	const res = await fetch(withBranch(`/api/v1/bom/project/${encodeURIComponent(projectUuid)}`, branch), { signal })
  if (!res.ok) return null
  return res.text()
}

export async function fetchBomById(bomUuid, signal) {
  if (!bomUuid) return null
  const res = await fetch(`/api/v1/bom/id/${encodeURIComponent(bomUuid)}`, { signal })
  if (!res.ok) return null
  const raw = await res.text()
  console.info(`[wolfee][api] fetchBomById bom=${bomUuid} bytes=${raw.length}`)
  return raw
}

export async function fetchScanHistory(projectUuid, signal, branch) {
	const res = await fetch(withBranch(`/api/v1/scan/project/${encodeURIComponent(projectUuid)}`, branch), { signal })
  if (!res.ok) return []
  const jobs = await res.json()
  console.info(`[wolfee][api] fetchScanHistory project=${projectUuid} jobs=${Array.isArray(jobs) ? jobs.length : 0}`)
  return jobs
}

export async function fetchFindings(projectUuid, signal, branch) {
	const res = await fetch(
		withBranch(`/api/v1/finding/project/${encodeURIComponent(projectUuid)}?pageSize=10000`, branch),
    { signal }
  )
  if (!res.ok) {
    const err = await res.json().catch(() => ({}))
    const error = new Error(err.message || err.error || `HTTP ${res.status}`)
    error.status = res.status
    throw error
  }
  const total = parseInt(res.headers.get('X-Total-Count') || '0', 10)
  const data  = await res.json()
  if (total > data.length) {
    console.warn(`[wolfee] findings truncated: got ${data.length} of ${total}`)
  }
  return data
}

export async function fetchComponents(projectUuid, signal, branch) {
	const res = await fetch(withBranch(`/api/v1/component/project/${encodeURIComponent(projectUuid)}`, branch), { signal })
  if (!res.ok) {
    const err = new Error(`HTTP ${res.status}`)
    err.status = res.status
    throw err
  }
  return res.json()
}

// One call for the whole portfolio. Asking per project would mean N requests
// just to render a single "projects failing" number.
export async function fetchPortfolioQualityGate(signal) {
  const res = await fetch('/api/v1/quality-gate', { signal })
  if (!res.ok) return null
  return res.json()
}

// The branch verdict the pipeline sees: SBOM findings and container reports
// scored together against the project rules.
export async function fetchQualityGate(projectUuid, signal, branch) {
	const res = await fetch(withBranch(`/api/v1/quality-gate/project/${encodeURIComponent(projectUuid)}`, branch), { signal })
  if (!res.ok) return null
  return res.json()
}

// The dependency graph lives in its own table, not on the component records —
// without it the Deps tab can only show a flat list of direct packages.
export async function fetchComponentEdges(projectUuid, signal, branch) {
	const res = await fetch(withBranch(`/api/v1/component/edges/${encodeURIComponent(projectUuid)}`, branch), { signal })
  if (!res.ok) {
    console.warn(`[wolfee] component edges unavailable: HTTP ${res.status}`)
    return []
  }
  const edges = await res.json()
  return Array.isArray(edges) ? edges : []
}

export async function fetchFindingsByBOM(bomUuid, signal) {
  if (!bomUuid) return []
  const res = await fetch(
    `/api/v1/finding/bom/${encodeURIComponent(bomUuid)}?pageSize=10000`,
    { signal }
  )
  if (!res.ok) return []
  const findings = await res.json()
  console.info(`[wolfee][api] fetchFindingsByBOM bom=${bomUuid} findings=${Array.isArray(findings) ? findings.length : 0}`)
  return findings
}

export async function fetchComponentsByBOM(bomUuid, signal) {
  if (!bomUuid) return []
  const res = await fetch(`/api/v1/component/bom/${encodeURIComponent(bomUuid)}?pageSize=10000`, { signal })
  if (!res.ok) return []
  const components = await res.json()
  console.info(`[wolfee][api] fetchComponentsByBOM bom=${bomUuid} components=${Array.isArray(components) ? components.length : 0}`)
  return components
}

export async function fetchMetrics(projectUuid, signal, branch) {
	const res = await fetch(withBranch(`/api/v1/metrics/project/${encodeURIComponent(projectUuid)}/current`, branch), { signal })
  if (!res.ok) return null
  return res.json()
}

export async function fetchRulesConfig(signal) {
  const res = await fetch('/api/rules', { signal })
  if (!res.ok) {
    const err = await res.json().catch(() => ({}))
    throw new Error(err.error || `HTTP ${res.status}`)
  }
  return res.json()
}

export async function saveRulesConfig(payload, signal) {
  const res = await fetch('/api/rules', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
    signal,
  })
  if (!res.ok) {
    const err = await res.json().catch(() => ({}))
    throw new Error(err.error || `HTTP ${res.status}`)
  }
  return res.json()
}

export async function rescanBom(projectUuid, signal, branch) {
	const res = await fetch(withBranch(`/api/v1/bom/rescan/${encodeURIComponent(projectUuid)}`, branch), { method: 'POST', signal })
  if (!res.ok) {
    const err = await res.json().catch(() => ({}))
    throw new Error(err.message || err.error || `HTTP ${res.status}`)
  }
  return res.json()
}

export async function fetchImportSummary(projectUuid, signal, branch) {
	const res = await fetch(withBranch(`/api/v1/bom/summary/${encodeURIComponent(projectUuid)}`, branch), { signal })
  if (!res.ok) return null
  return res.json()
}

export async function updateFindingAnalysis(findingUuid, projectUuid, state, comment, author, signal) {
  const res = await fetch(`/api/v1/finding/${findingUuid}/analysis?project=${encodeURIComponent(projectUuid)}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ state, comment, author }),
    signal,
  })
  if (!res.ok) {
    const err = await res.json().catch(() => ({}))
    throw new Error(err.error || `HTTP ${res.status}`)
  }
  return res.json()
}

export async function fetchFindingAudit(findingUuid, signal) {
  const res = await fetch(`/api/v1/finding/${findingUuid}/audit`, { signal })
  if (!res.ok) return []
  return res.json()
}

export async function fetchProjectRules(projectUuid, signal) {
  const res = await fetch(`/api/v1/project-rules/${encodeURIComponent(projectUuid)}`, { signal })
  if (!res.ok) return null
  return res.json()
}

export async function saveProjectRules(projectUuid, payload, signal) {
  const res = await fetch(`/api/v1/project-rules/${encodeURIComponent(projectUuid)}`, {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
    signal,
  })
  if (!res.ok) {
    const err = await res.json().catch(() => ({}))
    throw new Error(err.error || `HTTP ${res.status}`)
  }
  return res.json()
}

const CONCURRENCY = 8

function componentToScannable(c) {
  const fromPurl = parsePurl(c.purl)
  if (fromPurl) return fromPurl

  const name = c.name || c.Name
  const version = c.version || c.Version
  if (!name || !version) return null

  let system = 'NPM'
  const typeHint = (c.purl || c.type || '').toLowerCase()
  if (typeHint.includes('maven') || (c.group && name.match(/^[a-z0-9.-]+$/i) && c.group.includes('.'))) system = 'MAVEN'
  else if (typeHint.includes('pypi') || typeHint.includes('python')) system = 'PYPI'
  else if (typeHint.includes('gem') || typeHint.includes('ruby')) system = 'RUBYGEMS'
  else if (typeHint.includes('golang') || typeHint.includes('go/'))  system = 'GO'
  else if (typeHint.includes('cargo') || typeHint.includes('rust'))  system = 'CARGO'
  else if (typeHint.includes('nuget') || typeHint.includes('dotnet')) system = 'NUGET'
  else if (typeHint.includes('composer') || typeHint.includes('packagist')) system = 'PACKAGIST'

  let fullName = name
  if (system === 'MAVEN' && c.group) fullName = `${c.group}:${name}`

  return { system, name: fullName, version, purl: c.purl || '' }
}

export async function scanSbom(components, onProgress, signal) {
  const scannable = []
  const originals = []
  const skipped = []
  for (const c of components || []) {
    const s = componentToScannable(c)
    if (s) {
      scannable.push(s)
      originals.push(c)
    } else {
      skipped.push(c.name || c.purl || '<unnamed>')
    }
  }
  if (skipped.length) {
    console.warn(`[wolfee] scanSbom: ${skipped.length}/${components.length} components skipped (no purl/name/version): ${skipped.slice(0, 5).join(', ')}${skipped.length > 5 ? '…' : ''}`)
  }

  const results = new Array(scannable.length).fill(null)
  const errors = []
  let done = 0, idx = 0
  const worker = async () => {
    while (true) {
      if (signal?.aborted) break
      const i = idx++
      if (i >= scannable.length) break
      const c = scannable[i]
      const orig = originals[i]
      try {
        const r = await scanPackage(c.name, c.system, c.version, signal)
        results[i] = {
          ...r,
          _purl: c.purl || orig?.purl || '',
          _name: c.name,
          _bomRef: orig?.['bom-ref'] || orig?._sbomRef || null,
        }
      } catch (e) {
        if (e.name === 'AbortError') break
        errors.push(`${c.name}@${c.version}: ${e.message}`)
      }
      done++
      onProgress?.(done, scannable.length)
    }
  }
  const workers = Array.from({ length: Math.min(CONCURRENCY, scannable.length) }, worker)
  await Promise.all(workers)
  if (errors.length) {
    console.warn(`[wolfee] scanSbom: ${errors.length} package scans failed. First few: ${errors.slice(0, 3).join(' | ')}`)
  }
  return results.filter(Boolean)
}

export async function fetchTriage(projectUuid, signal) {
  const res = await fetch(`/api/v1/triage/${encodeURIComponent(projectUuid)}`, { signal })
  if (!res.ok) return []
  const data = await res.json()
  return data.map(e => ({
    ...e,
    pkg: e.pkg || e.sub || e.Sub || '',
    ver: e.ver || e.id || e.ID || '',
  }))
}

export async function addTriage(projectUuid, { vulnId, pkg, ver, note, action, expires, author }, signal) {
  const res = await fetch(`/api/v1/triage/${encodeURIComponent(projectUuid)}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ vulnId, pkg: pkg || '', ver: ver || '', note, action, expires: expires || null, author: author || '' }),
    signal,
  })
  if (!res.ok) throw new Error(`Triage save failed: HTTP ${res.status}`)
  return res.json()
}

export async function removeTriage(projectUuid, vulnId, pkg, ver, signal) {
  const params = new URLSearchParams()
  if (pkg) params.set('pkg', pkg)
  if (ver) params.set('ver', ver)
  const res = await fetch(
    `/api/v1/triage/${encodeURIComponent(projectUuid)}/${encodeURIComponent(vulnId)}?${params}`,
    { method: 'DELETE', signal }
  )
  if (!res.ok) throw new Error(`Triage remove failed: HTTP ${res.status}`)
}

export async function listImageScans(projectUuid, signalOrOpts) {
  const opts = signalOrOpts && typeof signalOrOpts === 'object' && !('aborted' in signalOrOpts)
    ? signalOrOpts
    : { signal: signalOrOpts }
  const limit  = Number.isFinite(opts.limit)  ? opts.limit  : 1000
  const offset = Number.isFinite(opts.offset) ? opts.offset : 0
	const url = withBranch(`/api/v1/image-scan/project/${encodeURIComponent(projectUuid)}?limit=${limit}&offset=${offset}`, opts.branch)
  const res = await fetch(url, { signal: opts.signal })
  if (!res.ok) throw new Error(`Image scans list failed: HTTP ${res.status}`)
  const data = await res.json()
  const items = Array.isArray(data) ? data : []
  Object.defineProperty(items, 'total', {
    value: Number(res.headers.get('X-Total-Count')) || items.length,
    enumerable: false,
  })
  return items
}

export async function uploadImageScan(projectUuid, normalized, signal, branch) {
	const res = await fetch(withBranch(`/api/v1/image-scan/project/${encodeURIComponent(projectUuid)}`, branch), {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(normalized),
    signal,
  })
  if (!res.ok) throw new Error(`Image scan upload failed: HTTP ${res.status}`)
  return res.json()
}

export async function getImageScan(scanId, signal) {
  const res = await fetch(`/api/v1/image-scan/${encodeURIComponent(scanId)}`, { signal })
  if (!res.ok) throw new Error(`Image scan fetch failed: HTTP ${res.status}`)
  return res.json()
}

export async function deleteImageScan(scanId, signal) {
  const res = await fetch(`/api/v1/image-scan/${encodeURIComponent(scanId)}`, { method: 'DELETE', signal })
  if (!res.ok && res.status !== 204) throw new Error(`Image scan delete failed: HTTP ${res.status}`)
}

export async function deleteBom(bomUUID, signal) {
  const res = await fetch(`/api/v1/bom/id/${encodeURIComponent(bomUUID)}`, { method: 'DELETE', signal })
  if (!res.ok && res.status !== 204) throw new Error(`BOM delete failed: HTTP ${res.status}`)
}

export async function fetchCveDetail(cveId, signal) {
  if (!cveId) return null
  const res = await fetch(`/api/v1/cve/${encodeURIComponent(cveId)}`, { signal })
  if (res.status === 404 || res.status === 400) return null
  if (!res.ok) throw new Error(`CVE detail fetch failed: HTTP ${res.status}`)
  return res.json()
}

export async function fetchCVEBatch(cveIds, signal) {
  if (!cveIds || !cveIds.length) return {}
  const unique = [...new Set(cveIds.map(id => String(id).toUpperCase()).filter(id => /^CVE-/.test(id)))]
  if (!unique.length) return {}
  const res = await fetch('/api/v1/cve-batch', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ ids: unique }),
    signal,
  })
  if (!res.ok) return {}
  return res.json().catch(() => ({}))
}


async function authReq(url, opts = {}) {
  const res = await fetch(url, {
    headers: { 'Content-Type': 'application/json' },
    ...opts,
  })
  if (!res.ok) {
    const err = await res.json().catch(() => ({}))
    throw new Error(err.message || err.error || `HTTP ${res.status}`)
  }
  if (res.status === 204) return null
  return res.json()
}

export function login(username, password, remember = false) {
  return authReq('/api/v1/auth/login', {
    method: 'POST',
    body: JSON.stringify({ username, password, remember }),
  })
}

export function fetchMe() {
  return authReq('/api/v1/auth/me')
}

export function changePassword(currentPassword, newPassword) {
  return authReq('/api/v1/auth/change-password', {
    method: 'POST',
    body: JSON.stringify({ currentPassword, newPassword }),
  })
}


export function adminListUsers()            { return authReq('/api/v1/admin/users') }
export function adminCreateUser(payload)    { return authReq('/api/v1/admin/users', { method: 'PUT', body: JSON.stringify(payload) }) }
export function adminUpdateUser(id, patch)  { return authReq(`/api/v1/admin/users/${id}`, { method: 'POST', body: JSON.stringify(patch) }) }
export function adminDeleteUser(id)         { return authReq(`/api/v1/admin/users/${id}`, { method: 'DELETE' }) }

export function adminListTeams()            { return authReq('/api/v1/admin/teams') }
export function adminCreateTeam(payload)    { return authReq('/api/v1/admin/teams', { method: 'PUT', body: JSON.stringify(payload) }) }
export function adminUpdateTeam(id, patch)  { return authReq(`/api/v1/admin/teams/${id}`, { method: 'POST', body: JSON.stringify(patch) }) }
export function adminDeleteTeam(id)         { return authReq(`/api/v1/admin/teams/${id}`, { method: 'DELETE' }) }

export function adminListApiKeys()          { return authReq('/api/v1/admin/api-keys') }
export function adminCreateApiKey(teamId, comment) { return authReq('/api/v1/admin/api-keys', { method: 'PUT', body: JSON.stringify({ teamId, comment }) }) }
export function adminDeleteApiKey(id)       { return authReq(`/api/v1/admin/api-keys/${id}`, { method: 'DELETE' }) }

export function adminListPermissions()      { return authReq('/api/v1/admin/permissions') }

export function adminGetProjectAcl(projectUuid) { return authReq(`/api/v1/admin/acl/project/${projectUuid}`) }
export function adminSetProjectAcl(projectUuid, teamIds) {
  return authReq('/api/v1/admin/acl', { method: 'PUT', body: JSON.stringify({ projectUuid, teamIds }) })
}

export function fetchProjects() {
  return authReq('/api/v1/project')
}
