export const REACH_CFG = {
  REACHABLE: { icon: '●', label: 'Reachable', color: 'var(--crit)', bg: 'rgba(208,64,96,.06)', border: 'rgba(208,64,96,.2)', desc: 'The vulnerable function is called from your codebase. This CVE is confirmed exploitable.' },
  IN_USE: { icon: '◐', label: 'In use', color: 'var(--med)', bg: 'rgba(168,128,32,.06)', border: 'rgba(168,128,32,.28)', desc: 'The package is imported in your codebase, but symbol-level reachability is unknown — it is not confirmed whether the vulnerable function itself is called.' },
  NOT_REACHABLE: { icon: '○', label: 'Not reachable', color: 'var(--safe)', bg: 'rgba(26,138,90,.06)', border: 'rgba(26,138,90,.2)', desc: 'The vulnerable function is not called in your codebase. Risk is significantly reduced.' },
  UNKNOWN: { icon: '□', label: 'Unknown', color: 'var(--dim)', bg: 'var(--card)', border: 'var(--border)', desc: 'Could not determine reachability.' },
}

export const roleStyle = r => {
  const s = String(r || '').toLowerCase()
  if (s === 'sink') return { bg: 'rgba(208,64,96,.1)', color: '#d04060' }
  if (s === 'validator') return { bg: 'rgba(42,106,170,.1)', color: 'var(--low)' }
  if (s === 'sanitizer') return { bg: 'rgba(26,138,90,.1)', color: 'var(--safe)' }
  return { bg: 'var(--card)', color: 'var(--dim)' }
}

export const confStyle = c => {
  const s = String(c || '').toLowerCase()
  if (s === 'high') return { bg: 'rgba(26,138,90,.1)', color: 'var(--safe)' }
  if (s === 'medium') return { bg: 'rgba(168,128,32,.1)', color: 'var(--med)' }
  return { bg: 'var(--card)', color: 'var(--dim)', border: '1px solid var(--border)' }
}

export const Pill = ({ rs, children }) => (
  <span style={{ fontSize: 9, fontWeight: 700, padding: '2px 7px', borderRadius: 4, fontFamily: 'var(--mono)', textTransform: 'uppercase', letterSpacing: '.04em', ...rs }}>
    {children}
  </span>
)

export const MiniBlock = ({ label, full, children }) => (
  <div style={{ background: 'var(--card)', border: '1px solid var(--border)', borderRadius: 8, padding: '10px 13px', gridColumn: full ? '1/-1' : 'auto' }}>
    <div style={{ fontSize: 9, fontWeight: 700, color: 'var(--dim)', textTransform: 'uppercase', letterSpacing: '.07em', marginBottom: 5 }}>{label}</div>
    <div style={{ fontSize: 12, color: 'var(--text)' }}>{children}</div>
  </div>
)

const KEYWORDS = new Set([
  'import', 'from', 'export', 'default', 'const', 'let', 'var', 'function',
  'return', 'new', 'await', 'async', 'class', 'extends', 'if', 'else',
  'require', 'as', 'try', 'catch', 'for', 'while', 'of', 'in', 'typeof',
  'package', 'func', 'type', 'struct', 'range', 'defer', 'go', 'chan', 'map',
])

export function highlight(code) {
  const out = []
  const re = /(\/\/[^\n]*)|('(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*"|`(?:[^`\\]|\\.)*`)|([A-Za-z_$][\w$]*)|(\s+)|([^\sA-Za-z_$]+)/g
  let m
  let i = 0
  while ((m = re.exec(code)) !== null) {
    if (m[1]) out.push(<span key={i++} style={{ color: '#7c8ba8', fontStyle: 'italic' }}>{m[1]}</span>)
    else if (m[2]) out.push(<span key={i++} style={{ color: '#4ade80' }}>{m[2]}</span>)
    else if (m[3]) out.push(<span key={i++} style={KEYWORDS.has(m[3]) ? { color: '#6ea8fe', fontWeight: 600 } : { color: '#e6e9ef' }}>{m[3]}</span>)
    else if (m[4]) out.push(<span key={i++}>{m[4]}</span>)
    else out.push(<span key={i++} style={{ color: '#c0c6d4' }}>{m[5]}</span>)
  }
  return out
}

export function verdictFor(reachable, packageUsage) {
  const r = String(reachable || '').trim().toLowerCase()
  if (r === 'reachable') return 'REACHABLE'
  if (r === 'in-use') return 'IN_USE'
  if (r === 'unreachable' || r === 'dead') return 'NOT_REACHABLE'
  const u = String(packageUsage || '').trim().toLowerCase()
  if (u === 'unused' || u === 'not-used') return 'NOT_REACHABLE'
  if (u.startsWith('used')) return 'IN_USE'
  return null
}

export function splitSite(site) {
  const s = String(site || '').trim()
  if (!s) return { file: '', line: '' }
  const idx = s.lastIndexOf(':')
  if (idx > 0 && /^\d+$/.test(s.slice(idx + 1))) {
    return { file: s.slice(0, idx), line: s.slice(idx + 1) }
  }
  return { file: s, line: '' }
}
