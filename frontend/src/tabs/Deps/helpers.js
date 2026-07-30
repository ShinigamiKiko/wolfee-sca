export const COL = { CRITICAL:'#d04060', HIGH:'#c87030', MEDIUM:'#a88020', LOW:'#2a6aaa', UNKNOWN:'#8aa0bc' }
export const BG = { CRITICAL:'rgba(208,64,96,.12)', HIGH:'rgba(200,112,48,.12)', MEDIUM:'rgba(168,128,32,.12)', LOW:'rgba(42,106,170,.12)', UNKNOWN:'rgba(138,160,188,.12)' }

export function sevTop(counts = {}) {
  if (counts.CRITICAL > 0) return 'CRITICAL'
  if (counts.HIGH > 0) return 'HIGH'
  if (counts.MEDIUM > 0) return 'MEDIUM'
  if (counts.LOW > 0) return 'LOW'
  return ''
}

export function buildTree(scanResults = [], components = [], sbomDeps = {}, sbomRoots = []) {

  const normName = (v) => (v || '').toString().trim().toLowerCase()
  const normPurl = (v) => (v || '').toString().trim().toLowerCase()
  const mkNV = (name, ver) => `${normName(name)}@${ver || ''}`
  const relationOf = c => String(c?._sbomRel || c?.relation || c?.Relation || (c?.scope === 'required' ? 'direct' : '')).toLowerCase()
  const isDirect = c => relationOf(c) === 'direct'

  const sbomByNV = new Map()
  const sbomByPurl = new Map()
  ;(components || []).forEach(c => {
    const bomRef = c?.['bom-ref'] || c?._sbomRef || ''
    if (!bomRef) return
    sbomByNV.set(mkNV(c.name, c.version), bomRef)
    if (c?.purl) sbomByPurl.set(normPurl(c.purl), bomRef)
  })

  const depKey = (dep = {}) => {
    const nvKey = mkNV(dep.name, dep.version || dep.ver)
    if (sbomByNV.has(nvKey)) return `bom:${sbomByNV.get(nvKey)}`
    if (dep.purl && sbomByPurl.has(normPurl(dep.purl))) return `bom:${sbomByPurl.get(normPurl(dep.purl))}`
    if (dep.bomRef) return `bom:${dep.bomRef}`
    if (dep.purl) return `purl:${normPurl(dep.purl)}`
    return `nv:${nvKey}`
  }

  const compByBomRef = new Map()
  ;(components || []).forEach(c => {
    const bomRef = c?.['bom-ref'] || c?._sbomRef
    if (bomRef) compByBomRef.set(bomRef, c)
  })

  const graph = { root: null, out: new Map() }
  const addEdge = (from, to) => {
    if (!from || !to) return
    if (!graph.out.has(from)) graph.out.set(from, new Set())
    graph.out.get(from).add(to)
  }

  const rootRef = (sbomRoots && sbomRoots.length) ? sbomRoots[0] : null
  const rootComp = rootRef ? compByBomRef.get(rootRef) : null
  graph.root = rootComp?.purl || (rootRef ? `bom:${rootRef}` : null)

  Object.entries(sbomDeps || {}).forEach(([fromRef, toRefs]) => {
    const fromComp = compByBomRef.get(fromRef)
    const fromId = fromComp
      ? depKey({ name: fromComp.name, version: fromComp.version, purl: fromComp.purl, bomRef: fromRef })
      : (fromRef === rootRef ? graph.root : `bom:${fromRef}`)

    ;(toRefs || []).forEach(toRef => {
      const toComp = compByBomRef.get(toRef)
      const toId = toComp
        ? depKey({ name: toComp.name, version: toComp.version, purl: toComp.purl, bomRef: toRef })
        : `bom:${toRef}`
      addEdge(fromId, toId)
    })
  })

  if (graph.root && (!graph.out.get(graph.root) || graph.out.get(graph.root).size === 0)) {
    ;(components || []).forEach(c => {
      if (!isDirect(c)) return
      const id = depKey({ name: c.name, version: c.version, purl: c.purl, bomRef: c['bom-ref'] || c._sbomRef })
      addEdge(graph.root, id)
    })
  }

  const relationById = new Map()
  const shortestPathById = new Map()
  const idToName = new Map()
  ;(components || []).forEach(c => {
    const id = depKey({ name: c.name, version: c.version, purl: c.purl, bomRef: c['bom-ref'] || c._sbomRef })
    idToName.set(id, c.name)
  })
  if (graph.root) idToName.set(graph.root, rootComp?.name || 'root')

  if (graph.root) {
    const q = [[graph.root]]
    let qHead = 0
    const seen = new Set([graph.root])
    while (qHead < q.length) {
      const path = q[qHead++]
      const cur = path[path.length - 1]
      ;[...(graph.out.get(cur) || [])].forEach(nxt => {
        if (seen.has(nxt)) return
        seen.add(nxt)
        const np = [...path, nxt]
        shortestPathById.set(nxt, np)
        relationById.set(nxt, path.length === 1 ? 'direct' : 'transitive')
        q.push(np)
      })
    }
  }

  const sbomRootNames = new Set(
    scanResults.filter(sr => sr.rel === 'direct' && sr.rawDeps?.length > 0).map(sr => sr.pkg)
  )

  const nodeMap = new Map()
  const nodeByNV = new Map()
  const getOrCreate = (dep = {}) => {
    const key = depKey(dep)
    if (!nodeMap.has(key)) {
      nodeMap.set(key, {
        id: key,
        name: dep.name || '',
        ver: dep.version || dep.ver || '',
        purl: dep.purl || '',
        bomRef: dep.bomRef || '',
        sys: dep.sys || dep.system || 'NPM',
        rel: relationById.get(key) || 'transitive',
        sev: '', cves: 0, vulns: [], toxic: false, reach: 'UNKNOWN',
        hasNestedVuln: false,
        children: [], parents: [], _parents: new Set(), _childIds: new Set(), _attached: false,
      })
      nodeByNV.set(mkNV(nodeMap.get(key).name, nodeMap.get(key).ver), nodeMap.get(key))
    }
    return nodeMap.get(key)
  }

  const rootSRsForBuild = scanResults.filter(sr => sbomRootNames.has(sr.pkg))
  rootSRsForBuild.forEach(sr => {
    const root = getOrCreate({ name: sr.pkg, version: sr.ver, sys: sr.sys, purl: sr.purl || sr._purl, bomRef: sr.bomRef || sr._bomRef })
    root.sev = sevTop(sr.counts || {})
    root.vulns = sr.vulns?.filter(v => v && (v.id || v.cve)) || []
    root.cves = root.vulns.length
    root.toxic = sr.toxic?.found || false
    root.rel = relationById.get(root.id) || root.rel

    ;(sr.rawDeps || []).forEach(d => {
      const node = getOrCreate({ ...d, sys: d.system || d.sys || sr.sys })
      const realVulns = (d.vulns || []).filter(v => v && (v.id || v.cve))
      if (realVulns.length > node.cves) { node.vulns = realVulns; node.cves = realVulns.length }
      if (d.toxic?.found) node.toxic = true
      if (d.counts) node.sev = node.sev || sevTop(d.counts)
      if (d.reach) node.reach = d.reach
      node.rel = relationById.get(node.id) || node.rel
      ;(d.parents || []).forEach(p => node._parents.add(p))
    })
  })

  const byRef = new Map()
  const byName = new Map()
  for (const n of nodeMap.values()) {
    if (n.purl && !byRef.has(n.purl)) byRef.set(n.purl, n)
    if (n.bomRef && !byRef.has(n.bomRef)) byRef.set(n.bomRef, n)
    const nn = normName(n.name)
    let arr = byName.get(nn)
    if (!arr) { arr = []; byName.set(nn, arr) }
    arr.push(n)
  }

  nodeMap.forEach(node => {
    const decodePurl = (raw = '') => raw.replace(/%40/gi, '@').replace(/%2F/gi, '/')
    const parseParentRef = (raw = '') => {
      const val = decodePurl((raw || '').toString().trim())
      if (!val) return { purl: '', name: '', version: '' }
      const m = val.match(/^pkg:[a-z]+\/(@[^/]+\/[^@]+|[^@]+)@(.+)$/i)
      if (m) return { purl: val, name: m[1], version: m[2] }
      const at = val.lastIndexOf('@')
      if (at > 0) {
        return { purl: '', name: val.slice(0, at), version: val.slice(at + 1) }
      }
      return { purl: val, name: val, version: '' }
    }

    node._parents.forEach(parentRef => {
      const pref = parseParentRef(parentRef)
      let parent = null
      if (pref.purl) parent = byRef.get(pref.purl) || null
      if (!parent) {
        const candidates = (byName.get(normName(pref.name)) || []).filter(n => {
          if (pref.version) return (n.ver || '').toString().trim() === pref.version
          return true
        })
        parent = pref.version ? candidates[0] : (candidates.length === 1 ? candidates[0] : null)
      }
      if (parent && parent.id !== node.id && !parent._childIds.has(node.id)) {
        parent.children.push(node)
        parent._childIds.add(node.id)
        node._attached = true
      }
    })
    node.parents = [...node._parents]
  })

  const seenRoots = new Set()
  const roots = []
  rootSRsForBuild.forEach(sr => {
    const root = getOrCreate({ name: sr.pkg, version: sr.ver, sys: sr.sys, purl: sr.purl || sr._purl, bomRef: sr.bomRef || sr._bomRef })
    if (!root || seenRoots.has(root.id)) return
    seenRoots.add(root.id); roots.push(root)
    ;(sr.rawDeps || []).forEach(d => {
      const node = getOrCreate({ ...d, sys: d.system || d.sys || sr.sys })
      if (!node || node._attached || node.name === sr.pkg) return
      if (node.id === root.id) return
      if (!root._childIds.has(node.id)) { root.children.push(node); root._childIds.add(node.id); node._attached = true }
    })
  })

  if (components.length) {
    components.forEach(c => {
      if (!c?.name) return
      const node = getOrCreate({
        name: c.name, version: c.version, purl: c.purl,
        bomRef: c['bom-ref'] || c._sbomRef, sys: 'NPM',
      })
      node.rel = relationById.get(node.id) || relationOf(c) || 'transitive'
    })

    Object.entries(sbomDeps || {}).forEach(([parentRef, childRefs]) => {
      const parentComp = compByBomRef.get(parentRef)
      if (!parentComp) return
      const parentNode = getOrCreate({ name: parentComp.name, version: parentComp.version, purl: parentComp.purl, bomRef: parentRef })
      ;(childRefs || []).forEach(childRef => {
        if (childRef === parentRef) return
        const childComp = compByBomRef.get(childRef)
        if (!childComp) return
        const childNode = getOrCreate({ name: childComp.name, version: childComp.version, purl: childComp.purl, bomRef: childRef })
        if (childNode.id === parentNode.id) return
			if (!parentNode._childIds.has(childNode.id)) {
          parentNode.children.push(childNode)
          parentNode._childIds.add(childNode.id)
          childNode._attached = true
        }
      })
    })

    components.filter(isDirect).forEach(c => {
      const node = getOrCreate({ name: c.name, version: c.version, purl: c.purl, bomRef: c['bom-ref'] || c._sbomRef })
      if (!seenRoots.has(node.id)) {
        seenRoots.add(node.id)
        roots.push(node)
      }
    })

    // Component endpoints may omit relation/scope when no dependency graph is
    // stored. Keep the dependency tab useful by showing every component.
    if (roots.length === 0) {
      components.forEach(c => {
        const node = getOrCreate({ name: c.name, version: c.version, purl: c.purl, bomRef: c['bom-ref'] || c._sbomRef })
        if (!seenRoots.has(node.id)) {
          seenRoots.add(node.id)
          node.rel = 'direct'
          roots.push(node)
        }
      })
    }
  }

  const scopedFromPurl = (purl = '') => {
    const m = purl.match(/pkg:[a-z]+\/(@[^/]+\/[^@]+|[^@?#]+)/i)
    return m ? m[1] : ''
  }
  scanResults.forEach(sr => {
    const realVulns = (sr.vulns || []).filter(v => v && (v.id || v.cve))
    if (!realVulns.length) return

    const srPurl = normPurl(sr.purl || sr._purl || '')
    const srVer  = (sr.ver || '').toString().trim()

    let node = null
    if (sr._bomRef && nodeMap.has(`bom:${sr._bomRef}`)) node = nodeMap.get(`bom:${sr._bomRef}`)
    if (!node && srPurl) {
      const bomRef = sbomByPurl.get(srPurl)
      if (bomRef) node = nodeMap.get(`bom:${bomRef}`)
    }
    if (!node) {
      node = nodeByNV.get(mkNV(sr.pkg, srVer)) || null
      if (!node) {
        const scoped = scopedFromPurl(sr.purl || sr._purl || '')
        node = nodeByNV.get(mkNV(scoped, srVer)) || null
      }
    }

    if (node && realVulns.length > (node.cves || 0)) {
      node.vulns = realVulns
      node.cves  = realVulns.length
      node.sev   = node.sev || sevTop(sr.counts || {})
      if (sr.toxic?.found) node.toxic = true
    }
  })

  nodeMap.forEach(node => {
    if ((relationById.get(node.id) || node.rel) !== 'direct' || seenRoots.has(node.id)) return
    seenRoots.add(node.id)
    roots.push(node)
  })

  nodeMap.forEach(node => {
    node.rel = relationById.get(node.id) || node.rel
    node.introducedVia = (shortestPathById.get(node.id) || []).map(id => idToName.get(id) || id.replace(/^.*:/, '')).join(' -> ')
  })

  const markVulnBranch = (node, stack = new Set(), memo = new Map()) => {
    if (!node?.id) return false
    if (memo.has(node.id)) return memo.get(node.id)
    if (stack.has(node.id)) return false

    stack.add(node.id)
    const own = (node.cves || 0) > 0
    const childHas = (node.children || []).some(child => markVulnBranch(child, stack, memo))
    stack.delete(node.id)

    const hasAny = own || childHas
    node.hasNestedVuln = childHas
    memo.set(node.id, hasAny)
    return hasAny
  }
  const vulnMemo = new Map()
  nodeMap.forEach(node => markVulnBranch(node, new Set(), vulnMemo))

  const toxicMemo = new Map()
  const markToxicBranch = (node, stack = new Set()) => {
    if (!node?.id || stack.has(node.id)) return false
    if (toxicMemo.has(node.id)) return toxicMemo.get(node.id)
    stack.add(node.id)
    const hasToxic = (node.children || []).some(child => child.toxic || markToxicBranch(child, stack))
    stack.delete(node.id)
    toxicMemo.set(node.id, hasToxic)
    node.hasToxicDescendant = hasToxic
    return hasToxic
  }
  nodeMap.forEach(node => markToxicBranch(node))

  const sortVis = new Set()
  const sortKids = (node) => {
    if (sortVis.has(node.id)) return
    sortVis.add(node.id)
    node.children.sort((a,b)=> (b.cves-a.cves) || (b.toxic?1:0)-(a.toxic?1:0) || a.name.localeCompare(b.name))
    node.children.forEach(sortKids)
  }
  roots.forEach(sortKids)

  const rank = { CRITICAL:4, HIGH:3, MEDIUM:2, LOW:1, '':0 }
  roots.sort((a,b)=> (rank[b.sev]||0)-(rank[a.sev]||0) || b.cves-a.cves)
  return roots
}

export const allNodes = (nodes, out = []) => {
  const seen = new Set(out.map(n => n?.id || n?.name).filter(Boolean))
  const stack = [...(nodes || [])].reverse()
  while (stack.length) {
    const n = stack.pop()
    const key = n?.id || n?.name
    if (!key || seen.has(key)) continue
    seen.add(key)
    out.push(n)
    for (let i = (n.children || []).length - 1; i >= 0; i--) stack.push(n.children[i])
  }
  return out
}

export function matches(n, q, mode) {
  if (mode==='direct' && n.rel!=='direct') return false
  if (mode==='vuln' && n.cves===0) return false
  if (mode==='toxic' && !n.toxic) return false
  if (mode==='reach' && n.reach!=='REACHABLE') return false
  if (mode==='poc' && !(n.vulns||[]).some(v=>v?.pocs?.length>0)) return false
  if (q && !n.name.toLowerCase().includes(q.toLowerCase())) return false
  return true
}

export function visibleRows(nodes, q, mode, openMap) {
  const order = []
  const seen = new Set()
  const stack = [...(nodes || [])].reverse()
  while (stack.length) {
    const node = stack.pop()
    if (!node?.id || seen.has(node.id)) continue
    seen.add(node.id)
    order.push(node)
    for (let i = (node.children || []).length - 1; i >= 0; i--) stack.push(node.children[i])
  }

  const visible = new Map()
  for (let i = order.length - 1; i >= 0; i--) {
    const node = order[i]
    visible.set(node.id, matches(node, q, mode) || (node.children || []).some(child => visible.get(child.id)))
  }

  const rows = []
  const rendered = new Set()
  const rowStack = [...(nodes || [])].reverse().map(node => ({ node, depth: 0 }))
  while (rowStack.length) {
    const { node, depth } = rowStack.pop()
    if (!node?.id || rendered.has(node.id) || !visible.get(node.id)) continue
    rendered.add(node.id)
    const open = !!openMap[node.id]
    rows.push({
      node,
      depth,
      open,
      hasVisibleDescendant: (node.children || []).some(child => visible.get(child.id)),
    })
    if (open) {
      for (let i = (node.children || []).length - 1; i >= 0; i--) {
        const child = node.children[i]
        if (visible.get(child.id)) rowStack.push({ node: child, depth: depth + 1 })
      }
    }
  }
  return rows
}

export function indexNodes(nodes) {
	const nodeById = new Map()
	const childrenById = new Map()
	const stack = [...(nodes || [])]
	while (stack.length) {
		const node = stack.pop()
		if (!node?.id || nodeById.has(node.id)) continue
		nodeById.set(node.id, node)
		childrenById.set(node.id, node.children || [])
		for (const child of node.children || []) stack.push(child)
	}
	return { nodeById, childrenById }
}
