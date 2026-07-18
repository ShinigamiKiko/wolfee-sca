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
      if (c?._sbomRel !== 'direct') return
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
    const seen = new Set([graph.root])
    while (q.length) {
      const path = q.shift()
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

  const nodeMap = {}
  const getOrCreate = (dep = {}) => {
    const key = depKey(dep)
    if (!nodeMap[key]) {
      nodeMap[key] = {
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
      }
    }
    return nodeMap[key]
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
  for (const n of Object.values(nodeMap)) {
    if (n.purl && !byRef.has(n.purl)) byRef.set(n.purl, n)
    if (n.bomRef && !byRef.has(n.bomRef)) byRef.set(n.bomRef, n)
    const nn = normName(n.name)
    let arr = byName.get(nn)
    if (!arr) { arr = []; byName.set(nn, arr) }
    arr.push(n)
  }

  Object.values(nodeMap).forEach(node => {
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
      node.rel = relationById.get(node.id) || c._sbomRel || 'transitive'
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
        if (!parentNode.children.find(n => n.id === childNode.id)) {
          parentNode.children.push(childNode)
          childNode._attached = true
        }
      })
    })

    components.filter(c => c._sbomRel === 'direct').forEach(c => {
      const node = getOrCreate({ name: c.name, version: c.version, purl: c.purl, bomRef: c['bom-ref'] || c._sbomRef })
      if (!seenRoots.has(node.id)) {
        seenRoots.add(node.id)
        roots.push(node)
      }
    })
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
    if (sr._bomRef && nodeMap[`bom:${sr._bomRef}`]) node = nodeMap[`bom:${sr._bomRef}`]
    if (!node && srPurl) {
      const bomRef = sbomByPurl.get(srPurl)
      if (bomRef) node = nodeMap[`bom:${bomRef}`]
    }
    if (!node) {
      node = Object.values(nodeMap).find(n => {
        const nVer = (n.ver || '').toString().trim()
        if (srVer && nVer !== srVer) return false
        if (normName(n.name) === normName(sr.pkg)) return true
        const nScoped = scopedFromPurl(n.purl || '')
        if (nScoped && normName(nScoped) === normName(sr.pkg)) return true
        return false
      })
    }

    if (node && realVulns.length > (node.cves || 0)) {
      node.vulns = realVulns
      node.cves  = realVulns.length
      node.sev   = node.sev || sevTop(sr.counts || {})
      if (sr.toxic?.found) node.toxic = true
    }
  })

  Object.values(nodeMap).forEach(node => {
    if ((relationById.get(node.id) || node.rel) !== 'direct' || seenRoots.has(node.id)) return
    seenRoots.add(node.id)
    roots.push(node)
  })

  Object.values(nodeMap).forEach(node => {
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
  Object.values(nodeMap).forEach(node => markVulnBranch(node, new Set(), vulnMemo))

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

export const hasToxicDesc = (node) => {
  const walk = (cur, seen = new Set()) => {
    const key = cur?.id || cur?.name
    if (!key || seen.has(key)) return false
    seen.add(key)
    return (cur.children || []).some(c => c.toxic || walk(c, seen))
  }
  return walk(node)
}

export const allNodes = (nodes, out = []) => {
  const seen = new Set(out.map(n => n?.id || n?.name).filter(Boolean))
  const walk = (arr) => {
    ;(arr || []).forEach(n => {
      const key = n?.id || n?.name
      if (!key || seen.has(key)) return
      seen.add(key); out.push(n); walk(n.children || [])
    })
  }
  walk(nodes)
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

export const hasVisDesc = (n, q, mode) => {
  const walk = (cur, seen = new Set()) => {
    const key = cur?.id || cur?.name
    if (!key || seen.has(key)) return false
    seen.add(key)
    return (cur.children || []).some(c => matches(c, q, mode) || walk(c, seen))
  }
  return walk(n)
}
