import { useState, useCallback, useEffect, useRef } from 'react'
import {
  fetchTriage, addTriage, removeTriage,
  deleteBom,
  fetchImportSummary,
} from '../lib/api'
import {
  apiToLocal,
  formatScanAt,
  makeLocal,
  slugify,
  uid,
  uniqueSlug,
} from './projects/helpers'
import { buildScanResultsFromRaw } from './projects/scanResults'
import { buildFindingsResults } from './projects/findingsResults'

export function useProjects() {
  const [projects, setProjects] = useState([])
  const [loading, setLoading] = useState(true)
  const [loadErr, setLoadErr] = useState(null)
  const [triageByProject, setTriageByProject] = useState({})

  const deletedUUIDsRef = useRef(new Set())
  const projectsRef = useRef(projects)
  projectsRef.current = projects

  const addProject = useCallback((name, onCreated) => {
    const normalizedName = name.trim()
    const existing = projectsRef.current
    if (existing.some(p => (p.name || '').trim().toLowerCase() === normalizedName.toLowerCase())) return null

    const slug = slugify(normalizedName)
    const id = uniqueSlug(slug, existing)
    const createdProject = { ...makeLocal(id, normalizedName), id }
    setProjects(prev => prev.some(p => p.id === id) ? prev : [...prev, createdProject])

    fetch('/api/v1/project', {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: normalizedName, classifier: 'APPLICATION' }),
    })
      .then(r => r.ok ? r.json() : null)
      .then(created => {
        if (!created) {
          setProjects(cur => cur.filter(p => p.id !== id))
          return
        }
        setProjects(cur => cur.map(p2 => (p2.id === id ? { ...p2, ...apiToLocal(created), id: p2.id } : p2)))
        onCreated?.({ ...apiToLocal(created), id })
      })
      .catch(err => {
        console.error('[store] addProject failed:', err)
        setProjects(cur => cur.filter(p => p.id !== id))
      })

    return createdProject
  }, [])

  const deleteProject = useCallback((id) => {
    const uuid = projectsRef.current.find(x => x.id === id)?._uuid || null
    if (uuid) deletedUUIDsRef.current.add(uuid)
    setProjects(prev => prev.filter(x => x.id !== id))
    if (uuid) return fetch(`/api/v1/project/${uuid}`, { method: 'DELETE' }).then(response => {
      if (!response.ok) throw new Error(`Delete failed: HTTP ${response.status}`)
    })
    return Promise.resolve()
  }, [])

  const importSbom = useCallback((id, parsed) => {
    setProjects(prev => prev.map(p => {
      if (p.id !== id) return p
      const pkgs = parsed.totalComponents || parsed.components.length
      const prevScans = p.scans || []
      const lastScan = prevScans[prevScans.length - 1]
      const sbomData = {
        fmt: parsed.fmt,
        scanner: parsed.scanner || null,
        pkgs,
        components: parsed.components,
        scanComponents: parsed.scanComponents || null,
        sbomDeps: parsed.sbomDeps || null,
        sbomRoots: parsed.sbomRoots || null,
      }

      const isPendingSameImport = lastScan
        && lastScan.pkgs === pkgs
        && lastScan.scanResults == null
        && lastScan.s == null
        && lastScan.components == null

      const importRecord = isPendingSameImport
        ? { ...lastScan, ...sbomData }
        : {
            id: uid(),
            at: new Date(),
            label: `Scan ${prevScans.length + 1}`,
            ...sbomData,
            s: null,
            t: null,
            poc: false,
            tox: false,
            scanResults: null,
            diff: prevScans.length > 0 ? pkgs - (prevScans[prevScans.length - 1].pkgs || 0) : null,
            diffCve: null,
          }

      const updatedScans = isPendingSameImport
        ? prevScans.map((sc, i) => i === prevScans.length - 1 ? importRecord : sc)
        : [...prevScans, importRecord]

      return {
        ...p,
        fmt: parsed.fmt,
        scanner: parsed.scanner || null,
        pkgs,
        components: parsed.components,
        scanComponents: parsed.scanComponents || null,
        sbomDeps: parsed.sbomDeps || null,
        sbomRoots: parsed.sbomRoots || null,
        st: 'idle', s: null, t: null, sat: null,
        scanResults: null,
        scans: updatedScans,
        activeScan: updatedScans.length - 1,
      }
    }))
  }, [])

  const startScan = useCallback((id, done, total) => {
    setProjects(prev => prev.map(p => p.id !== id ? p : { ...p, st: 'scanning', sp: total ? `${done}/${total}` : '...' }))
  }, [])

	const cancelScan = useCallback((id) => {
    setProjects(prev => prev.map(p => p.id !== id ? p : { ...p, st: '', sp: '' }))
	}, [])

	const clearProjectData = useCallback((id) => {
		setProjects(prev => prev.map(p => p.id !== id ? p : {
			...p,
			scans: [], activeScan: -1, scanResults: null,
			components: [], scanComponents: [], sbomDeps: {}, sbomRoots: [],
			pkgs: 0, fmt: null, importSummary: null,
			s: null, t: null, poc: false, tox: false, kev: false,
			gate: null, sat: null, st: 'idle', sp: '',
		}))
	}, [])

  const saveScanResults = useCallback((id, rawResults, opts = {}) => {
    const createNewScan = !!opts.createNewScan
    setProjects(prev => prev.map(p => {
      if (p.id !== id) return p
      const built = buildScanResultsFromRaw(p, rawResults, createNewScan)
      return {
        ...p,
        st: 'scanned',
        sat: formatScanAt(built.newScan.at),
        s: built.s,
        t: built.uniqVulns.length,
        poc: built.newScan.poc,
        tox: built.newScan.tox,
        scanResults: built.allPkgs,
        scans: built.updatedScans,
        activeScan: built.updatedScans.length - 1,
      }
    }))
  }, [])

  const setActiveScan = useCallback((id, scanIdx) => {
    setProjects(prev => prev.map(p => {
      if (p.id !== id) return p
      const scan = p.scans[scanIdx]
      if (!scan) return p
      return {
        ...p,
        activeScan: scanIdx,
        scanResults: scan.scanResults,
        s: scan.s,
        t: scan.t,
        poc: scan.poc,
        tox: scan.tox,
        sat: formatScanAt(scan.at),
        st: 'scanned',
      }
    }))
  }, [])

  const deleteScan = useCallback((id, scanIdx) => {
    let bomUUID = null
    setProjects(prev => prev.map(p => {
      if (p.id !== id) return p
      const scans = Array.isArray(p.scans) ? [...p.scans] : []
      if (scanIdx < 0 || scanIdx >= scans.length) return p

      bomUUID = scans[scanIdx]?.bomUUID || null

      const updatedScans = scans.filter((_, i) => i !== scanIdx)
      if (updatedScans.length === 0) {
        return {
          ...p,
          scans: [], activeScan: -1, scanResults: null,
          components: [], scanComponents: [], sbomDeps: {}, sbomRoots: [],
          pkgs: 0, s: null, t: null, poc: false, tox: false, sat: null, st: 'idle',
        }
      }

      let nextActive = p.activeScan >= 0 ? p.activeScan : updatedScans.length - 1
      if (scanIdx < nextActive) nextActive -= 1
      if (nextActive >= updatedScans.length) nextActive = updatedScans.length - 1
      if (nextActive < 0) nextActive = updatedScans.length - 1

      const active = updatedScans[nextActive]
      return {
        ...p,
        scans: updatedScans,
        activeScan: nextActive,
        scanResults: active.scanResults || null,
        components: active.components || [],
        scanComponents: active.scanComponents || [],
        sbomDeps: active.sbomDeps || {},
        sbomRoots: active.sbomRoots || [],
        fmt: active.fmt ?? p.fmt,
        scanner: active.scanner ?? p.scanner ?? null,
        pkgs: active.pkgs ?? 0,
        s: active.s ?? null,
        t: active.t ?? null,
        poc: !!active.poc,
        tox: !!active.tox,
        sat: formatScanAt(active.at),
        st: active.scanResults ? 'scanned' : 'idle',
      }
    }))
    if (bomUUID) deleteBom(bomUUID).catch(err => console.warn('[store] deleteScan bom cleanup failed', err))
  }, [])

  const saveFindingsResults = useCallback((id, findings, components, opts = {}) => {
    setProjects(prev => prev.map(p => {
      if (p.id !== id) return p
      const built = buildFindingsResults(p, findings, components, opts)
      const scanRecord = built.scanRecord

      console.info(
        `[wolfee][sbom-tab] scan saved` +
        ` project=${id}` +
        ` bom=${scanRecord.bomUUID || '-'}` +
        ` scans=${built.updatedScans.length}` +
        ` pkgs=${scanRecord.pkgs || 0}` +
        ` vulns=${scanRecord.t || 0}`,
      )

      return {
        ...p,
        st: 'scanned',
        sat: formatScanAt(new Date()),
        s: built.s,
        t: built.uniqVulns.length,
        poc: built.hasPoc,
        tox: built.hasTox,
        kev: built.hasKev,
        gate: built.projectGate,
        scanResults: built.allPkgs,
        scans: built.updatedScans,
        activeScan: built.updatedScans.length - 1,
        pkgs: scanRecord.pkgs ?? p.pkgs,
        fmt: scanRecord.fmt ?? p.fmt,
        scanner: scanRecord.scanner ?? p.scanner ?? null,
        components: scanRecord.components || p.components || undefined,
        scanComponents: scanRecord.scanComponents || p.scanComponents || undefined,
        sbomDeps: scanRecord.sbomDeps || p.sbomDeps || undefined,
        sbomRoots: scanRecord.sbomRoots || p.sbomRoots || undefined,
      }
    }))
  }, [])

  const saveFindingsResultsBatch = useCallback((id, snapshots) => {
    setProjects(prev => prev.map(p => {
      if (p.id !== id) return p
      let next = {
        ...p,
        scans: [], activeScan: -1, scanResults: null,
        components: null, scanComponents: null, sbomDeps: null, sbomRoots: null,
        st: 'idle', s: null, t: null, poc: false, tox: false, sat: null,
      }

      for (const snapshot of snapshots || []) {
        const built = buildFindingsResults(next, snapshot.findings || [], snapshot.components || [], {
          createNewScan: true,
          bomUUID: snapshot.bomUUID,
          at: snapshot.at,
          sbom: snapshot.sbom,
        })
        const scanRecord = built.scanRecord
        next = {
          ...next,
          st: 'scanned',
          sat: formatScanAt(scanRecord.at),
          s: built.s,
          t: built.uniqVulns.length,
          poc: built.hasPoc,
          tox: built.hasTox,
          kev: built.hasKev,
          gate: built.projectGate,
          scanResults: built.allPkgs,
          scans: built.updatedScans,
          activeScan: built.updatedScans.length - 1,
          pkgs: scanRecord.pkgs ?? next.pkgs,
          fmt: scanRecord.fmt ?? next.fmt,
          scanner: scanRecord.scanner ?? next.scanner ?? null,
          components: scanRecord.components || next.components || undefined,
          scanComponents: scanRecord.scanComponents || next.scanComponents || undefined,
          sbomDeps: scanRecord.sbomDeps || next.sbomDeps || undefined,
          sbomRoots: scanRecord.sbomRoots || next.sbomRoots || undefined,
        }
      }
      return next
    }))
  }, [])

  const addProjectFromApi = useCallback((ap) => {
    setProjects(prev => {
      const local = apiToLocal(ap)
      if (prev.find(p => p.id === local.id || p._uuid === ap.uuid)) return prev
      return [...prev, local]
    })
  }, [])

  const saveImportSummary = useCallback((id, summary) => {
    setProjects(prev => prev.map(p => p.id !== id ? p : { ...p, importSummary: summary }))
  }, [])

  useEffect(() => {
    let cancelled = false
    fetch('/api/v1/project')
      .then(r => {
        if (!r.ok) throw new Error(`Server returned ${r.status}`)
        return r.json()
      })
      .then(async list => {
        if (cancelled) return
        const locals = (list || [])
          .map(apiToLocal)
          .filter(p => !deletedUUIDsRef.current.has(p._uuid))
        const hydrated = await Promise.all(locals.map(async p => {
          const summary = await fetchImportSummary(p._uuid).catch(() => null)
          if (!summary || summary.available === false) return p
          return {
            ...p,
            pkgs: summary.totalComponents ?? p.pkgs,
            t: summary.findingsTotal ?? p.t,
            s: {
              C: summary.criticalCount ?? 0,
              H: summary.highCount ?? 0,
              M: summary.mediumCount ?? 0,
              L: summary.lowCount ?? 0,
            },
          }
        }))
        setProjects(hydrated)
        setLoadErr(null)
        if (!cancelled) setLoading(false)

        const triageResults = await Promise.all(hydrated.map(p =>
          fetchTriage(p._uuid).then(entries => [p.id, entries || []]).catch(() => [p.id, []]),
        ))
        if (cancelled) return
        setTriageByProject(Object.fromEntries(triageResults))

        // Project data is loaded by ProjectDetail for the selected branch only.
      })
      .catch(err => {
        if (cancelled) return
        setLoadErr(err?.message || 'Cannot connect to server')
        setLoading(false)
      })
    return () => { cancelled = true }
  }, [saveFindingsResults])

  const triageByProjectRef = useRef(triageByProject)
  triageByProjectRef.current = triageByProject

  const triageVulnGlobal = useCallback(async ({ vulnId, pkg, ver, action, note, expires, author = 'global' }) => {
    const affected = []
    const vulnIdUp = (vulnId || '').toUpperCase()
    projectsRef.current.forEach(p => {
      const match = (p.scanResults || []).find(sr => {
        if (sr.pkg !== pkg) return false
        if (ver && sr.ver !== ver) return false
        return (sr.vulns || []).some(v =>
          (v.id || v.cve || '').toUpperCase() === vulnIdUp ||
          (v.aliases || []).some(a => (a || '').toUpperCase() === vulnIdUp)
        )
      })
      if (match) affected.push({ projectId: p.id, uuid: p._uuid, pkg: match.pkg, ver: match.ver })
    })

    const entry = { vulnId, pkg, ver, action, note, expires, author }
    const results = await Promise.allSettled(affected.map(a => addTriage(a.uuid, { ...entry, pkg: a.pkg, ver: a.ver })))
    setTriageByProject(prev => {
      const next = { ...prev }
      affected.forEach((a, i) => {
        if (results[i].status !== 'fulfilled') return
        const list = (next[a.projectId] || []).filter(e => !(e.vulnId?.toUpperCase() === vulnId?.toUpperCase() && e.pkg === a.pkg && e.ver === a.ver))
        next[a.projectId] = [...list, { ...entry, pkg: a.pkg, ver: a.ver }]
      })
      return next
    })
    return affected.length
  }, [])

  const untriageVulnGlobal = useCallback(async ({ vulnId, pkg, ver }) => {
    const affected = []
    const vulnIdUp = (vulnId || '').toUpperCase()
    projectsRef.current.forEach(p => {
      const entries = triageByProjectRef.current[p.id] || []
      const hit = entries.find(e => (e.vulnId || '').toUpperCase() === vulnIdUp && e.pkg === pkg && (ver ? e.ver === ver : true))
      if (hit) affected.push({ projectId: p.id, uuid: p._uuid, pkg: hit.pkg, ver: hit.ver })
    })
    await Promise.allSettled(affected.map(a => removeTriage(a.uuid, vulnId, a.pkg, a.ver)))
    setTriageByProject(prev => {
      const next = { ...prev }
      affected.forEach(a => {
        next[a.projectId] = (next[a.projectId] || []).filter(e => !(e.vulnId?.toUpperCase() === vulnId?.toUpperCase() && e.pkg === a.pkg && e.ver === a.ver))
      })
      return next
    })
    return affected.length
  }, [])

  const syncTriageForProject = useCallback((projectId, entries) => {
    setTriageByProject(prev => ({ ...prev, [projectId]: entries || [] }))
  }, [])

  const triageVulnForProject = useCallback(async ({ projectId, vulnId, pkg, ver, action, note, expires, author = 'global' }) => {
    const proj = projects.find(p => p.id === projectId)
    if (!proj) return 0
    const entry = { vulnId, pkg, ver, action, note, expires, author }
    await addTriage(proj._uuid, entry)
    setTriageByProject(prev => {
      const list = (prev[projectId] || []).filter(e => !(e.vulnId?.toUpperCase() === vulnId?.toUpperCase() && e.pkg === pkg && e.ver === ver))
      return { ...prev, [projectId]: [...list, entry] }
    })
    return 1
  }, [projects])

  const untriageVulnForProject = useCallback(async ({ projectId, vulnId, pkg, ver }) => {
    const proj = projects.find(p => p.id === projectId)
    if (!proj) return 0
    await removeTriage(proj._uuid, vulnId, pkg, ver)
    setTriageByProject(prev => ({
      ...prev,
      [projectId]: (prev[projectId] || []).filter(e => !(e.vulnId?.toUpperCase() === vulnId?.toUpperCase() && e.pkg === pkg && e.ver === ver)),
    }))
    return 1
  }, [projects])

  return {
    projects, loading, loadErr,
    addProject, addProjectFromApi, deleteProject, deleteScan,
		importSbom, startScan, cancelScan, clearProjectData,
    saveScanResults, saveFindingsResults, saveFindingsResultsBatch, saveImportSummary,
    setActiveScan,
    triageByProject, triageVulnGlobal, untriageVulnGlobal,
    triageVulnForProject, untriageVulnForProject, syncTriageForProject,
  }
}
