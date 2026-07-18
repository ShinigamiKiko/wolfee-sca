const _chainCache = new WeakMap()

function getOrBuildGraph(project) {
  const existing = _chainCache.get(project)
  if (existing) return existing

  const scanResults = project?.scanResults || []
  const components = project?.components || []
  const sbomDeps = project?.sbomDeps || {}

  const scopedFromPurl = (purl = '') => {
    const decoded = purl.replace(/%40/gi, '@').replace(/%2F/gi, '/')
    const m = decoded.match(/pkg:[a-z]+\/(@[^/]+\/[^@]+|[^@?#]+)/i)
    return m ? m[1] : ''
  }
  const nameOfRef = (ref = '') => scopedFromPurl(ref) || ref

  const parentMap = {}
  const directRefs = new Set()
  const purlByName = {}

  const addParent = (child, parent) => {
    if (!child || !parent || child === parent) return
    if (!parentMap[child]) parentMap[child] = new Set()
    parentMap[child].add(parent)
  }

  components.forEach(c => {
    const refs = [c.purl, c['bom-ref'], c._sbomRef].filter(Boolean)
    const name = c.name || nameOfRef(refs[0] || '')
    refs.forEach(ref => {
      if (!purlByName[name]) purlByName[name] = []
      if (!purlByName[name].includes(ref)) purlByName[name].push(ref)
    })
    if (c._sbomRel === 'direct' || c.relation === 'direct') refs.forEach(r => directRefs.add(r))
    ;(c.parents || []).forEach(p => refs.forEach(r => addParent(r, p)))
  })

  Object.entries(sbomDeps).forEach(([parentRef, children]) => {
    ;(children || []).forEach(childRef => addParent(childRef, parentRef))
  })

  scanResults.forEach(sr => {
    if (sr.rel === 'direct') {
      const refs = [sr.purl, sr._purl, sr._bomRef].filter(Boolean)
      refs.forEach(r => directRefs.add(r))
      const name = sr.pkg
      if (name) {
        if (!purlByName[name]) purlByName[name] = []
        refs.forEach(r => { if (!purlByName[name].includes(r)) purlByName[name].push(r) })
      }
    }
    ;(sr.rawDeps || []).forEach(d => {
      const childRefs = [d.purl, d.bomRef].filter(Boolean)
      ;(d.parents || []).forEach(pp => childRefs.forEach(cr => addParent(cr, pp)))
      if (d.name && childRefs.length) {
        if (!purlByName[d.name]) purlByName[d.name] = []
        childRefs.forEach(r => { if (!purlByName[d.name].includes(r)) purlByName[d.name].push(r) })
      }
    })
  })

  const graph = {
    parentMap, directRefs, purlByName,
    components, nameOfRef,
    results: new Map(),
  }
  _chainCache.set(project, graph)
  return graph
}

export function buildChain(pkgName, pkgVer, project) {
  if (!project) return { chain: [pkgName], root: pkgName, rootVer: '', chains: [] }
  const graph = getOrBuildGraph(project)
  const memoKey = (pkgName || '') + '@' + (pkgVer || '')
  if (graph.results.has(memoKey)) return graph.results.get(memoKey)
  const { parentMap, directRefs, purlByName, components, nameOfRef } = graph

  let targetRefs = []
  if (pkgVer) {
    const exact = components.find(c => c.name === pkgName && (c.version || '') === pkgVer)
    if (exact) targetRefs = [exact.purl, exact['bom-ref'], exact._sbomRef].filter(Boolean)
  }
  if (!targetRefs.length) targetRefs = purlByName[pkgName] || []
  if (!targetRefs.length) {
    const result = { chain: [pkgName], root: pkgName, rootVer: '', chains: [] }
    graph.results.set(memoKey, result)
    return result
  }

  const MAX_PATHS = 8
  const MAX_DEPTH = 20
  const MAX_VISITED = 20000
  const allPaths = []
  const seenPathKeys = new Set()
  let visited = 0

  for (const targetRef of targetRefs) {
    if (allPaths.length >= MAX_PATHS) break
    const queue = [{ ref: targetRef, path: [targetRef], onPath: new Set([targetRef]) }]
    let head = 0
    while (head < queue.length && allPaths.length < MAX_PATHS && visited < MAX_VISITED) {
      const { ref, path, onPath } = queue[head++]
      visited++

      if (path.length > MAX_DEPTH) continue
      const parents = parentMap[ref]

      if (directRefs.has(ref) && path.length > 1) {
        const key = path.join('>')
        if (!seenPathKeys.has(key)) {
          seenPathKeys.add(key)
          allPaths.push(path)
        }
        continue
      }

      if (!parents || parents.size === 0) {
        if (path.length > 1) {
          const key = path.join('>')
          if (!seenPathKeys.has(key)) {
            seenPathKeys.add(key)
            allPaths.push(path)
          }
        }
        continue
      }

      for (const parentRef of parents) {
        if (onPath.has(parentRef)) continue
        const nextPath = [parentRef, ...path]
        const nextOn = new Set(onPath)
        nextOn.add(parentRef)
        queue.push({ ref: parentRef, path: nextPath, onPath: nextOn })
      }
    }
  }

  if (!allPaths.length) {
    const result = { chain: [pkgName], root: pkgName, rootVer: '', chains: [] }
    graph.results.set(memoKey, result)
    return result
  }

  const compByRef = new Map()
  components.forEach(c => {
    if (c.purl) compByRef.set(c.purl, c)
    if (c['bom-ref']) compByRef.set(c['bom-ref'], c)
    if (c._sbomRef) compByRef.set(c._sbomRef, c)
  })

  const chains = allPaths.map(refPath => {
    const names = refPath.map(nameOfRef)
    const rootComp = compByRef.get(refPath[0])
    return { chain: names, refs: refPath, rootVer: rootComp?.version || '' }
  })

  const uniq = []
  const seenNameSeq = new Set()
  for (const c of chains) {
    const k = c.chain.join('>')
    if (seenNameSeq.has(k)) continue
    seenNameSeq.add(k)
    uniq.push(c)
  }

  const primary = uniq.slice().sort((a, b) => a.chain.length - b.chain.length)[0]
  const result = {
    chain: primary.chain,
    root: primary.chain[0],
    rootVer: primary.rootVer,
    chains: uniq,
  }
  graph.results.set(memoKey, result)
  return result
}
