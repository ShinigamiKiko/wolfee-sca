import { useState, useRef, useCallback, useEffect } from 'react'
import Overview  from '../../tabs/Overview'
import SbomTab   from '../../tabs/Sbom'
import ImagesTab from '../../tabs/Images'
import VulnsTab  from '../../tabs/Vulns'
import DepsTab   from '../../tabs/Deps'
import TriageView from '../../tabs/Triage'
import ProjectSettings from '../../tabs/ProjectSettings'
import {
  uploadBom,
  rescanBom,
  waitForBomProcessing,
  fetchBom,
  fetchComponents,
  fetchComponentEdges,
  fetchFindings,
  fetchComponentsByBOM,
  fetchFindingsByBOM,
	fetchScanHistory,
	fetchBomById,
	fetchCVEBatch,
	fetchProjectBranches,
	fetchImportSummary,
} from '../../lib/api'
import { parseSbom, sbomFromComponents, sbomVulnsToFindings, enrichComponentsFromSbom } from './utils'
import ActionButton from '../../components/ActionButton'
import ConfirmDialog from '../../components/ConfirmDialog'
import { useAsyncAction } from '../../hooks/useAsyncAction'

const TABS = ['Overview', 'SBOM', 'Images', 'Vulnerabilities', 'Dependencies', 'Triage', 'Settings']
const TAB_SLUGS = ['overview', 'sbom', 'images', 'vulnerabilities', 'dependencies', 'triage', 'settings']

function getInitialTab() {
  const slug = new URLSearchParams(window.location.search).get('tab') || ''
  const idx = TAB_SLUGS.indexOf(slug.toLowerCase())
  return idx >= 0 ? idx : 0
}


// Everything the worker already knew but never told anyone: components it could
// not scan, OS packages that belong to an image report, and scans that finished
// only partially. Silence here is what made a completely empty report look like
// a clean one.
function ScanHealth({ summary }) {
  if (!summary || summary.available === false) return null
  const failed  = summary.scanFailedComponents || 0
  const system  = summary.systemComponents || 0
  const unknown = Math.max(0, (summary.unknownComponents || 0) - system)
  const partial = String(summary.bomStatus || '').toUpperCase() === 'PARTIAL'
  if (!failed && !system && !unknown && !partial) return null

  const notes = []
  if (failed) notes.push({
    tone: 'crit',
    text: `${failed} component${failed === 1 ? '' : 's'} could not be scanned — this report is incomplete.`,
  })
  if (partial) notes.push({
    tone: 'warn',
    text: 'Partial scan: some packages were skipped, so counts are lower than reality.',
  })
  if (system) notes.push({
    tone: 'info',
    text: `${system} OS package${system === 1 ? '' : 's'} (deb/rpm/apk) are not scanned here. Upload the container report in the Images tab to see their vulnerabilities.`,
  })
  if (unknown) notes.push({
    tone: 'dim',
    text: `${unknown} component${unknown === 1 ? '' : 's'} have no recognizable purl and were skipped.`,
  })

  const palette = {
    crit: { fg: 'var(--crit)', bg: 'rgba(224,40,74,.06)',  bd: 'rgba(224,40,74,.25)' },
    warn: { fg: 'var(--high)', bg: 'rgba(200,112,48,.06)', bd: 'rgba(200,112,48,.25)' },
    info: { fg: 'var(--accent)', bg: 'rgba(26,95,255,.05)', bd: 'rgba(26,95,255,.2)' },
    dim:  { fg: 'var(--sub)',  bg: 'var(--card)',          bd: 'var(--border)' },
  }
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 6, margin: '0 0 12px' }}>
      {notes.map((n, i) => {
        const c = palette[n.tone]
        return (
          <div key={i} style={{ fontSize: 11, color: c.fg, background: c.bg, border: `1px solid ${c.bd}`, borderRadius: 8, padding: '7px 12px' }}>
            {n.text}
          </div>
        )
      })}
    </div>
  )
}

export default function ProjectDetail({ store, pid, onBack, auth }) {
  const [tab, setTab] = useState(getInitialTab)
	const [err, setErr] = useState(null)
	const [scanStatus, setScanStatus] = useState('')
	const [branches, setBranches] = useState([])
	const [selectedBranch, setSelectedBranch] = useState(null)
  const [branchesLoading, setBranchesLoading] = useState(true)
  const [batchSnapshot, setBatchSnapshot] = useState(null)
  const [settingsDirty, setSettingsDirty] = useState(false)
  const [deleteOpen, setDeleteOpen] = useState(false)
  // The store hydrates the default branch only; scan health must follow the
  // branch the user is actually looking at.
  const [branchSummary, setBranchSummary] = useState(null)
  const abortRef = useRef(null)

  useEffect(() => () => { abortRef.current?.abort() }, [])

	const updateLocationQuery = (nextTab, branch) => {
		const params = new URLSearchParams(window.location.search)
		const slug = TAB_SLUGS[nextTab]
		if (slug === 'overview') params.delete('tab')
		else params.set('tab', slug)
		if (branch) params.set('branch', branch)
		else params.delete('branch')
		const query = params.toString()
		window.history.replaceState({}, '', window.location.pathname + (query ? `?${query}` : ''))
	}

	const confirmSettingsExit = () => !settingsDirty || window.confirm('Discard unsaved project settings?')

	const handleTabChange = (i) => {
		if (tab === 6 && i !== 6 && !confirmSettingsExit()) return
		if (i !== 6) setSettingsDirty(false)
		setTab(i)
		updateLocationQuery(i, selectedBranch)
	}

  const { projects, saveFindingsResults, saveFindingsResultsBatch, startScan, cancelScan, clearProjectData, deleteProject, deleteScan } = store
  const { run: runDelete, pending: deleting } = useAsyncAction(async () => {
    await deleteProject(pid)
    setDeleteOpen(false)
    onBack()
  })
  const p = projects.find(x => x.id === pid)
  const apiId = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(p?._uuid || '')
    ? p._uuid
    : null

	useEffect(() => {
		if (!apiId) return
		const ctrl = new AbortController()
		setBranchesLoading(true)
		fetchProjectBranches(apiId, ctrl.signal)
			.then(list => {
				const available = Array.isArray(list) ? list : []
				setBranches(available)
				const requested = new URLSearchParams(window.location.search).get('branch')
				const selected = available.find(b => b.name === requested || b.uuid === requested)
					|| available.find(b => b.isDefault)
					|| available[0]
				setSelectedBranch(selected?.name || 'main')
			})
			.catch(e => {
				if (e.name === 'AbortError') return
        console.warn('[wolfee] branch metadata unavailable:', e.message)
        setBranches([])
				setSelectedBranch('main')
			})
			.finally(() => setBranchesLoading(false))
		return () => ctrl.abort()
	}, [apiId])

	useEffect(() => {
		if (!apiId || selectedBranch == null) return
		const ctrl = new AbortController()
		fetchImportSummary(apiId, ctrl.signal, selectedBranch)
			.then(result => setBranchSummary(result))
			.catch(() => setBranchSummary(null))
		return () => ctrl.abort()
	}, [apiId, selectedBranch])

	useEffect(() => {
		if (!p || selectedBranch == null) return
		let cancelled = false
		;(async () => {
			try {
			const jobs = await fetchScanHistory(apiId, undefined, selectedBranch)
			const seenBoms = new Set()
			const doneJobs = (jobs || [])
				.filter(j => /done/i.test(j.status || '') && j.bomUuid)
				.filter(j => !seenBoms.has(j.bomUuid) && seenBoms.add(j.bomUuid))
				.sort((a, b) => new Date(a.createdAt || 0) - new Date(b.createdAt || 0))

			if (doneJobs.length) {
				const snapshots = await Promise.all(doneJobs.map(async job => {
					const [rawBom, components, findings] = await Promise.all([
						fetchBomById(job.bomUuid),
						fetchComponentsByBOM(job.bomUuid),
						fetchFindingsByBOM(job.bomUuid),
					])
					const parsed = rawBom ? parseSbom(rawBom) : null
					if (!components?.length && !findings?.length && !parsed) return null
					const enrichedComponents = enrichComponentsFromSbom(components || [], parsed?.components || [])
					const sbomFindings = sbomVulnsToFindings(parsed?.sbomVulns || [], parsed?.components || [])
					return {
						bomUUID: job.bomUuid,
						at: job.createdAt ? new Date(job.createdAt) : undefined,
						findings: [...(findings || []), ...sbomFindings],
						components: enrichedComponents,
						sbom: parsed || sbomFromComponents(components || []),
					}
				}))
				if (cancelled) return
				saveFindingsResultsBatch(pid, snapshots.filter(Boolean))
				return
			}

			// Keep the active-BOM fallback for scans that are still processing.
			clearProjectData(pid)
			let branch = selectedBranch
			let components
			let findings
			let edges
			let rawBom
			try {
				[components, findings, edges, rawBom] = await Promise.all([
					fetchComponents(apiId, undefined, branch),
					fetchFindings(apiId, undefined, branch),
					fetchComponentEdges(apiId, undefined, branch),
					fetchBom(apiId, undefined, branch),
				])
			} catch (e) {
				if (e?.status !== 404 || branch === 'main') throw e
				branch = 'main'
				[components, findings, edges, rawBom] = await Promise.all([
					fetchComponents(apiId, undefined, branch),
					fetchFindings(apiId, undefined, branch),
					fetchComponentEdges(apiId, undefined, branch),
					fetchBom(apiId, undefined, branch),
				])
				if (!cancelled) {
					setSelectedBranch('main')
					updateLocationQuery(tab, 'main')
				}
			}
		if (cancelled) return
		const parsedBom = rawBom ? parseSbom(rawBom) : null
		const loadedComponents = components?.length ? components : (parsedBom?.components || [])
		if (!loadedComponents.length && !findings?.length) return
		const restoredSbom = parsedBom?.sbomDeps && Object.keys(parsedBom.sbomDeps).length
			? parsedBom
			: sbomFromComponents(loadedComponents, edges) || undefined
        saveFindingsResults(pid, findings || [], loadedComponents, {
          createNewScan: true,
          sbom: restoredSbom,
        })
      } catch {
        // A missing branch falls back to main above.
        if (!cancelled) setErr('Could not load project dependencies. Please retry.')
      }
    })()
    return () => { cancelled = true }
	}, [apiId, pid, selectedBranch, saveFindingsResults, saveFindingsResultsBatch, clearProjectData])

  const executeRescan = useCallback(async () => {
    if (!apiId) {
      setErr('Project is still being created. Please wait a moment and retry.')
      return
    }
    abortRef.current?.abort()
    const ctrl = new AbortController()
    abortRef.current = ctrl
    setErr(null)

    startScan(pid, 0, 1)
    setScanStatus('Re-scanning SBOM…')

    try {
		const queued = await rescanBom(apiId, ctrl.signal, selectedBranch)
      const done = await waitForBomProcessing(queued.token, ctrl.signal, () => {
        setScanStatus('Processing re-scan…')
      }, { maxSec: 300 })
      if (done?.error) throw new Error(done.error)

      const bomUUID = done?.bomUUID || ''
      const [components, findings] = bomUUID
        ? await Promise.all([
            fetchComponentsByBOM(bomUUID, ctrl.signal),
            fetchFindingsByBOM(bomUUID, ctrl.signal),
          ])
        : await Promise.all([
			fetchComponents(apiId, ctrl.signal, selectedBranch),
			fetchFindings(apiId, ctrl.signal, selectedBranch),
          ])
      const edges = await fetchComponentEdges(apiId, ctrl.signal, selectedBranch)

      saveFindingsResults(pid, findings || [], components || [], {
        createNewScan: true,
        bomUUID,
        sbom: sbomFromComponents(components, edges) || undefined,
      })
      setScanStatus('')

      if (bomUUID) {
        const initialCount = Array.isArray(findings) ? findings.length : 0
        ;(async () => {
          let lastCount = initialCount
          for (let i = 0; i < 20; i++) {
            if (ctrl.signal.aborted) return
            await new Promise(r => setTimeout(r, 3000))
            if (ctrl.signal.aborted) return
            const fresh = await fetchFindingsByBOM(bomUUID, ctrl.signal)
            if (!Array.isArray(fresh) || fresh.length === lastCount) continue
            lastCount = fresh.length
            saveFindingsResults(pid, fresh, components || [], {
              createNewScan: false,
              bomUUID,
            })
          }
        })().catch(e => {
          if (e?.name !== 'AbortError') console.warn('[wolfee][rescan] background refresh failed', e)
        })
      }
    } catch (e) {
      setScanStatus('')
      if (e.name === 'AbortError') { cancelScan(pid); return }
      cancelScan(pid)
      setErr('Re-scan failed: ' + e.message)
    }
	}, [pid, apiId, selectedBranch, saveFindingsResults, startScan, cancelScan])

  const executeDirectScan = useCallback(async (bomFile, parsed) => {
    if (!apiId) {
      setErr('Project is still being created. Please wait a moment and retry.')
      return
    }
    abortRef.current?.abort()
    const ctrl = new AbortController()
    abortRef.current = ctrl
    setErr(null)

    const rawTargets = Array.isArray(parsed?.components) && parsed.components.length
      ? parsed.components
      : (Array.isArray(parsed?.scanComponents) ? parsed.scanComponents : [])
    const estimatedTotal = rawTargets.length || 1

    startScan(pid, 0, estimatedTotal)
    setScanStatus(`Uploading SBOM…`)

    try {
      console.info(`[wolfee][sbom-tab] upload started project=${apiId}`)
		const upload = await uploadBom(apiId, bomFile, ctrl.signal, selectedBranch)
      const processingStartedAt = Date.now()
      const renderProcessing = () => {
        const sec = Math.max(0, Math.floor((Date.now() - processingStartedAt) / 1000))
        setScanStatus(`Processing SBOM... ${sec}s`)
      }
      renderProcessing()
      const processingTimer = setInterval(renderProcessing, 1000)
      let done
      try {
        done = await waitForBomProcessing(upload.token, ctrl.signal, renderProcessing, {
          maxSec: Math.max(180, Math.ceil(estimatedTotal / 2)),
        })
      } finally {
        clearInterval(processingTimer)
      }
      if (done?.error) throw new Error(done.error)

      const bomUUID = done?.bomUUID || ''
      const [components, findings] = bomUUID
        ? await Promise.all([
            fetchComponentsByBOM(bomUUID, ctrl.signal),
            fetchFindingsByBOM(bomUUID, ctrl.signal),
          ])
        : await Promise.all([
			fetchComponents(apiId, ctrl.signal, selectedBranch),
			fetchFindings(apiId, ctrl.signal, selectedBranch),
          ])
      const backendCount = Array.isArray(components) ? components.length : 0
      const localCount = Array.isArray(parsed?.components) ? parsed.components.length : 0
      console.info(`[wolfee][sbom-tab] component-count local=${localCount} backend=${backendCount} bom=${bomUUID || '-'}`)

      const enrichedComponents = enrichComponentsFromSbom(components, parsed?.components)
      const sbomFindings = sbomVulnsToFindings(parsed?.sbomVulns || [], parsed?.components || [])
      console.info(`[wolfee][sbom-tab] sbomVulns=${parsed?.sbomVulns?.length||0} sbomFindings=${sbomFindings.length}`)

      function mergeWithEnrichment(sbom, backend) {
        const sbomArr = Array.isArray(sbom) ? sbom : []
        const backendArr = Array.isArray(backend) ? backend : []
        // The backend has the current installed version and authoritative
        // range filtering. SBOM CVEs may enrich matching backend findings,
        // but must never resurrect a backend-filtered or fixed CVE.
        if (!backendArr.length) return []
        if (!sbomArr.length) return backendArr

        const idKeys = (v) => {
          if (!v) return []
          const ks = [v.vulnId, v.id, v.cve, v.ghsa]
          if (Array.isArray(v.aliases)) ks.push(...v.aliases)
          return ks.filter(Boolean).map(x => String(x).toUpperCase())
        }
        const slots = []
        const byId = new Map()
        const placeOrMerge = (f) => {
          const v = f?.vulnerability || {}
          const ks = idKeys(v)
          if (ks.length === 0) { slots.push(f); return }
          const compKey = f?.component ? `${f.component.purl || ''}|${f.component.name || ''}@${f.component.version || ''}` : ''
          let slotIdx = -1
          for (const k of ks) {
            const sk = `${compKey}::${k}`
            if (byId.has(sk)) { slotIdx = byId.get(sk); break }
          }
          if (slotIdx < 0) {
            slotIdx = slots.length
            slots.push(f)
          } else {
            slots[slotIdx] = mergeFindingPair(slots[slotIdx], f)
          }
          for (const k of ks) byId.set(`${compKey}::${k}`, slotIdx)
        }
        for (const f of backendArr) placeOrMerge(f)
        for (const f of sbomArr) {
          const keys = idKeys(f?.vulnerability || {})
          const compKey = f?.component ? `${f.component.purl || ''}|${f.component.name || ''}@${f.component.version || ''}` : ''
          if (keys.some(k => byId.has(`${compKey}::${k}`))) placeOrMerge(f)
        }
        const sbomOnlyUnknown = sbomArr.filter(f => !(f.vulnerability?.severity || '').match(/^(CRITICAL|HIGH|MEDIUM|LOW)$/i)).length
        console.info(`[wolfee][enrich] sbom=${sbomArr.length} backend=${backendArr.length} merged=${slots.length} sbom_unknown=${sbomOnlyUnknown}`)
        return slots
      }
      function mergeFindingPair(a, b) {
        const va = a?.vulnerability || {}
        const vb = b?.vulnerability || {}
        const pick = (x, y) => (x === undefined || x === null || x === '' ? y : x)
        const sevRank = (s) => ({ CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 }[String(s || '').toUpperCase()] || 0)
        const sev = sevRank(va.severity) >= sevRank(vb.severity) ? va.severity : vb.severity
        const numMax = (x, y) => Math.max(Number(x) || 0, Number(y) || 0)
        const unionArr = (x, y) => {
          const out = []
          const seen = new Set()
          for (const arr of [x, y]) {
            if (!Array.isArray(arr)) continue
            for (const v of arr) {
              const k = typeof v === 'string' ? v : JSON.stringify(v)
              if (!seen.has(k)) { seen.add(k); out.push(v) }
            }
          }
          return out
        }
        const mergedVuln = {
          ...va, ...vb,
          vulnId: pick(va.vulnId, vb.vulnId),
          id: pick(va.id, vb.id),
          cve: pick(va.cve, vb.cve),
          ghsa: pick(va.ghsa, vb.ghsa),
          severity: sev || va.severity || vb.severity,
          cvss: numMax(va.cvss, vb.cvss) || pick(va.cvss, vb.cvss),
          cvssV3: numMax(va.cvssV3, vb.cvssV3) || pick(va.cvssV3, vb.cvssV3),
          cvssV2: numMax(va.cvssV2, vb.cvssV2) || pick(va.cvssV2, vb.cvssV2),
          cvssVector: pick(va.cvssVector, vb.cvssVector),
          epss: numMax(va.epss, vb.epss) || pick(va.epss, vb.epss),
          epssPercentile: numMax(va.epssPercentile, vb.epssPercentile) || pick(va.epssPercentile, vb.epssPercentile),
          title: pick(va.title, vb.title),
          summary: pick(va.summary, vb.summary),
          description: pick(va.description, vb.description),
          fixedVersion: pick(va.fixedVersion, vb.fixedVersion),
          fixAvailable: va.fixAvailable || vb.fixAvailable || false,
          fixed: unionArr(va.fixed, vb.fixed),
          aliases: unionArr(va.aliases, vb.aliases),
          references: unionArr(va.references, vb.references),
          inKev: va.inKev || vb.inKev || false,
          poc: pick(va.poc, vb.poc),
          reachable: va.reachable || vb.reachable || false,
          callSite: pick(va.callSite, vb.callSite),
          callLine: pick(va.callLine, vb.callLine),
        }
        return { ...a, ...b, vulnerability: mergedVuln }
      }
      const allFindings = mergeWithEnrichment(sbomFindings, findings)

      const noMatchCVEs = allFindings
        .filter(f => !(f.vulnerability?.severity || '').match(/^(CRITICAL|HIGH|MEDIUM|LOW)$/i))
        .map(f => { const v = f.vulnerability || {}; return v.cve || v.vulnId || v.id || '' })
        .filter(id => /^CVE-/i.test(id))
      const nvdMap = await fetchCVEBatch(noMatchCVEs, ctrl.signal).catch(() => ({}))
      if (noMatchCVEs.length > 0) {
        const resolved = Object.entries(nvdMap).filter(([, v]) => v?.severity).map(([id, v]) => `${id}=${v.severity}`)
        console.info(`[wolfee][nvd-batch] queried=${noMatchCVEs.length} resolved=${resolved.length}${resolved.length ? ' ' + resolved.join(' ') : ''}`)
      }
      function applyNVD(findingsArr) {
        if (!Object.keys(nvdMap).length) return findingsArr
        return findingsArr.map(f => {
          const v = f.vulnerability || {}
          if ((v.severity || '').match(/^(CRITICAL|HIGH|MEDIUM|LOW)$/i)) return f
          const id = (v.cve || v.vulnId || v.id || '').toUpperCase()
          const nvd = nvdMap[id]
          if (!nvd?.severity) return f
          return { ...f, vulnerability: { ...v, severity: nvd.severity, cvssV3: nvd.score || v.cvssV3 || 0 } }
        })
      }

      saveFindingsResults(pid, applyNVD(allFindings), enrichedComponents, {
        createNewScan: true,
        bomUUID,
        sbom: parsed,
      })
      if (bomUUID) {
        const initialCount = Array.isArray(findings) ? findings.length : 0
        ;(async () => {
          let lastCount = initialCount
          for (let i = 0; i < 20; i++) {
            if (ctrl.signal.aborted) return
            await new Promise(r => setTimeout(r, 3000))
            if (ctrl.signal.aborted) return
            const fresh = await fetchFindingsByBOM(bomUUID, ctrl.signal)
            if (!Array.isArray(fresh) || fresh.length === lastCount) continue
            lastCount = fresh.length
            saveFindingsResults(pid, applyNVD(mergeWithEnrichment(sbomFindings, fresh)), enrichedComponents, {
              createNewScan: false,
              bomUUID,
              sbom: parsed,
            })
          }
        })().catch(err => {
          if (err?.name !== 'AbortError') {
            console.warn('[wolfee][sbom-tab] background findings refresh failed', err)
          }
        })
      }
      console.info(`[wolfee][sbom-tab] upload completed project=${apiId} bom=${bomUUID || '-'}`)
      setScanStatus('')
    } catch (e) {
      setScanStatus('')
      if (e.name === 'AbortError') { cancelScan(pid); return }
      cancelScan(pid)
      setErr('SBOM scan failed: ' + e.message)
    }
	}, [pid, apiId, selectedBranch, saveFindingsResults, startScan, cancelScan])

	  if (!p) return null

  const visibleP = batchSnapshot || p
  const scanning    = p.st === 'scanning'
  const scans       = visibleP.scans || []
  const activeScanIdx = visibleP.activeScan >= 0 ? visibleP.activeScan : scans.length - 1
  const activeScan  = scans[activeScanIdx] || null
  const prevScan    = activeScanIdx > 0 ? scans[activeScanIdx - 1] : null

  const pView = activeScan
    ? { ...visibleP,
        scanResults:    activeScan.scanResults ?? visibleP.scanResults,
        components:     activeScan.components     || visibleP.components,
        scanComponents: activeScan.scanComponents || visibleP.scanComponents,
        sbomDeps:       activeScan.sbomDeps       || visibleP.sbomDeps,
        sbomRoots:      activeScan.sbomRoots      || visibleP.sbomRoots,
        pkgs:           activeScan.pkgs           || visibleP.pkgs,
        fmt:            activeScan.fmt            || visibleP.fmt,
        s: activeScan.s, t: activeScan.t,
        poc: activeScan.poc, tox: activeScan.tox,
        st: activeScan.scanResults ? 'scanned' : (visibleP.st || 'idle'),
        _activeScan: activeScan, _prevScan: prevScan }
    : p

	const handleBranchChange = (event) => {
		const next = event.target.value
		if (!next || next === selectedBranch) return
		if (tab === 6 && !confirmSettingsExit()) return
		setSettingsDirty(false)
		abortRef.current?.abort()
		setErr(null)
		setScanStatus('')
		setSelectedBranch(next)
		updateLocationQuery(tab, next)
	}

	const handleBranchDeleted = (name) => {
		const remaining = branches.filter(branch => branch.name !== name)
		setBranches(remaining)
		if (selectedBranch === name) {
			const fallback = remaining.find(branch => branch.isDefault) || remaining[0]
			if (fallback) handleBranchChange({ target: { value: fallback.name } })
		}
	}

	const handleImportFile = async (files) => {
    const queue = Array.isArray(files) ? files : (files ? [files] : [])
    if (!queue.length) return
    setErr(null)
    if (queue.length > 1) setBatchSnapshot(p)
    try {
      for (const file of queue) {
        const parsed = await new Promise(resolve => {
          const reader = new FileReader()
          reader.onload = event => resolve(parseSbom(event.target.result))
          reader.onerror = () => resolve(null)
          reader.readAsText(file)
        })
        if (!parsed) console.warn('[wolfee][sbom-tab] local SBOM parse failed, fallback to backend ingest')
        await executeDirectScan(file, parsed)
      }
    } finally {
      if (queue.length > 1) setBatchSnapshot(null)
    }
  }

  const pkgCount    = visibleP.pkgs || 0
  const totalCves   = pView.t || 0
  const summary     = branchSummary || visibleP.importSummary

  const SummaryPanel = <ScanHealth summary={summary} />

  return (
    <div className="pg" style={{paddingBottom:0,display:'flex',flexDirection:'column',height:'100%',overflow:'hidden'}}>
      <button className="back-btn" onClick={() => { if (confirmSettingsExit()) { setSettingsDirty(false); onBack() } }}>← All projects</button>

      <div className="detail-head">
        <div>
		  <div className="detail-name" style={{display:'flex',alignItems:'center',gap:10}}>
			{visibleP.name}
			<label className="branch-switcher" title="Project branch">
			  <svg className="branch-switcher__icon" viewBox="0 0 16 16" aria-hidden="true">
				<circle cx="4" cy="3" r="1.7"/><circle cx="4" cy="13" r="1.7"/><circle cx="12" cy="5" r="1.7"/>
				<path d="M4 4.7v6.6M5.7 10.2c3.9 0 6.3-1.7 6.3-3.5"/>
			  </svg>
			  <span className="branch-switcher__label">Branch</span>
			  <select
				aria-label="Project branch"
				value={selectedBranch || ''}
				onChange={handleBranchChange}
				 disabled={branchesLoading || scanning}
			  >
				{branchesLoading && <option value="">Loading…</option>}
				{!branchesLoading && branches.length === 0 && (
				  <option value={selectedBranch || 'main'}>{selectedBranch || 'main'}</option>
				)}
				{branches.map(branch => (
				  <option key={branch.uuid || branch.name} value={branch.name}>
					{branch.name}{branch.isDefault ? ' · default' : ''}
				  </option>
				))}
			  </select>
			</label>
		  </div>
          <div className="detail-meta">
            {visibleP.pkgs > 0
              ? `${visibleP.pkgs} packages${scans.length > 0 ? ` · ${scans.length} scan${scans.length>1?'s':''}` : ''}`
              : 'No SBOM yet'}
          </div>
        </div>
        <div style={{display:'flex',gap:8,alignItems:'center'}}>
          {err && <span title={err} style={{fontSize:11,color:'var(--crit)',maxWidth:420,overflow:'hidden',textOverflow:'ellipsis',whiteSpace:'nowrap'}}>{err}</span>}
          {!batchSnapshot && scanning
            ? <button className="btn btn-outline" onClick={() => { abortRef.current?.abort(); cancelScan(pid); setScanStatus('') }}>
                <span className="spin-ico">↻</span> Cancel
              </button>
             : <ActionButton
                 className="btn btn-accent"
                 permission="BOM_UPLOAD"
                 can={auth?.can}
                  disabled={!apiId || !visibleP.components?.length}
                  disabledReason={!visibleP.components?.length ? 'Upload an SBOM before rescanning' : undefined}
                 onClick={executeRescan}
               >↗ Re-scan</ActionButton>
           }
          {auth?.can?.('PORTFOLIO_MANAGEMENT') && <ActionButton
            className="btn"
            permission="PORTFOLIO_MANAGEMENT"
            can={auth.can}
            onClick={() => setDeleteOpen(true)}
            style={{background:'transparent',border:'1px solid rgba(224,40,74,.3)',color:'var(--crit)'}}
          >✕ Delete</ActionButton>}
        </div>
      </div>


      <div className="dtabs" style={{background:'var(--white)'}}>
        {TABS.map((t, i) => {
          const triageCount = (store?.triageByProject?.[pid] || []).length
          const badge = i===1 ? pkgCount : i===3 ? totalCves : i===5 ? triageCount : null
          return (
            <button key={t} className={`dtab${tab===i?' on':''}`} onClick={() => handleTabChange(i)}>
              {t}
              {badge > 0 && <span className="dtab-badge">{badge}</span>}
            </button>
          )
        })}
      </div>

      <div style={{flex:1,overflowY:'auto'}}>
        <div className="pg" style={{paddingTop:0,paddingBottom:0}}>{SummaryPanel}</div>
        <div className={`dtab-section${tab===0?' on':''}`}>
          <div className="pg"><Overview project={pView} active={tab===0}/></div>
        </div>
          <div className={`dtab-section${tab===1?' on':''}`}>
          <div className="pg"><SbomTab project={pView} auth={auth} onDeleteScan={(scanIdx) => deleteScan(pid, scanIdx)} onImport={handleImportFile}/></div>
        </div>
        <div className={`dtab-section${tab===2?' on':''}`}>
			{tab === 2 && <div className="pg"><ImagesTab projectUuid={apiId} projectId={pid} branch={selectedBranch} store={store} auth={auth}/></div>}
        </div>
        <div className={`dtab-section${tab===3?' on':''}`}>
          <div className="pg"><VulnsTab project={pView} allProjects={projects} store={store}/></div>
        </div>
        <div className={`dtab-section${tab===4?' on':''}`}>
          {tab === 4 && <div className="pg"><DepsTab project={pView}/></div>}
        </div>
        <div className={`dtab-section${tab===5?' on':''}`}>
          {tab === 5 && <div className="pg"><TriageView projectId={pid} projectUuid={apiId} store={store} auth={auth}/></div>}
        </div>
        <div className={`dtab-section${tab===6?' on':''}`}>
          {tab === 6 && <ProjectSettings projectUuid={apiId} branches={branches} selectedBranch={selectedBranch} onBranchDeleted={handleBranchDeleted} onDirtyChange={setSettingsDirty}/>}
        </div>
      </div>
      <ConfirmDialog
        open={deleteOpen}
        title="Delete project?"
        message={`Delete “${visibleP.name}”? This cannot be undone.`}
        confirmLabel="Delete project"
        danger
        busy={deleting}
        onCancel={() => { if (!deleting) setDeleteOpen(false) }}
        onConfirm={() => runDelete().catch(error => setErr(error.message))}
      />
    </div>
  )
}
