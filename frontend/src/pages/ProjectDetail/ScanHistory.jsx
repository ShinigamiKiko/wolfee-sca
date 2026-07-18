const SEV = { C:'#e0284a', H:'#d45a0a', M:'#b88a00', L:'#1a5fff' }

const fmtDate = d => {
  if (!d) return ''
  const dt = d instanceof Date ? d : new Date(d)
  const date = dt.toLocaleDateString('en', { year:'numeric', month:'2-digit', day:'2-digit' }).replace(/\//g, '-')
  const time = dt.toLocaleTimeString('en', { hour:'2-digit', minute:'2-digit', second:'2-digit', hour12:false })
  return `${date}  ${time}`
}

export default function ScanHistory({ p, activeScanIdx, onSelect }) {
  const scans = p.scans || []
  if (!scans.length) return null

  return (
    <div style={{ background:'var(--white)', border:'1px solid var(--border)', borderRadius:'var(--r2)', overflow:'hidden', marginBottom:16, flexShrink:0 }}>
      <div style={{ display:'grid', gridTemplateColumns:'180px 1fr auto', gap:12, padding:'7px 18px', background:'var(--bg)', borderBottom:'1px solid var(--border)', fontSize:9, fontWeight:700, color:'var(--dim)', textTransform:'uppercase', letterSpacing:'.09em' }}><span>Date & time</span><span>Summary</span><span>Changes</span></div>
      {[...scans].reverse().map((scan, ri) => {
        const idx = scans.length - 1 - ri
        const isActive = idx === activeScanIdx
        const isLatest = idx === scans.length - 1
        const prevScan = idx > 0 ? scans[idx - 1] : null
        const diffCve = prevScan != null ? (scan.t || 0) - (prevScan.t || 0) : null
        const diffPkgs = prevScan != null ? (scan.pkgs || 0) - (prevScan.pkgs || 0) : null

        return <div key={scan.id} onClick={() => onSelect(idx)} style={{ display:'grid', gridTemplateColumns:'180px 1fr auto', gap:12, padding:'11px 18px', borderBottom:ri < scans.length - 1 ? '1px solid var(--border)' : 'none', cursor:'pointer', background:isActive ? 'var(--low-bg)' : 'var(--white)', boxShadow:isActive ? 'inset 0 0 0 1px var(--low-bd)' : 'none', transition:'all .13s', alignItems:'center' }}><div style={{ display:'flex', alignItems:'center', gap:8 }}><span style={{ fontFamily:'var(--mono)', fontSize:11, color:isActive ? 'var(--accent)' : 'var(--sub)', fontWeight:isActive ? 600 : 400 }}>{fmtDate(scan.at)}</span></div><div style={{ display:'flex', alignItems:'center', gap:8, flexWrap:'wrap' }}><span style={{ fontSize:11, color:'var(--sub)', fontFamily:'var(--mono)' }}>{scan.pkgs} pkgs</span>{scan.t != null ? scan.t > 0 ? <><span style={{ width:1, height:12, background:'var(--border)', display:'inline-block' }} /><span style={{ fontFamily:'var(--mono)', fontSize:12, fontWeight:700, color:'var(--crit)' }}>{scan.t} CVE</span>{scan.s?.C > 0 && <span style={{ fontSize:11, fontWeight:700, color:SEV.C }}>{scan.s.C} Critical</span>}{scan.s?.H > 0 && <span style={{ fontSize:11, fontWeight:700, color:SEV.H }}>{scan.s.H} High</span>}{scan.s?.M > 0 && <span style={{ fontSize:11, fontWeight:700, color:SEV.M }}>{scan.s.M} Medium</span>}{scan.s?.L > 0 && <span style={{ fontSize:11, fontWeight:700, color:SEV.L }}>{scan.s.L} Low</span>}</> : <><span style={{ width:1, height:12, background:'var(--border)', display:'inline-block' }} /><span style={{ fontSize:11, color:'var(--safe)' }}>✓ No CVEs</span></> : <span style={{ fontSize:11, color:'var(--dim)', fontStyle:'italic' }}>Not scanned yet</span>}</div><div style={{ display:'flex', alignItems:'center', gap:6, flexShrink:0 }}>{diffCve !== null && diffCve !== 0 && <span style={{ fontFamily:'var(--mono)', fontSize:11, fontWeight:700, color:diffCve > 0 ? SEV.C : 'var(--safe)', background:diffCve > 0 ? 'var(--crit-bg)' : 'var(--safe-bg)', border:`1px solid ${diffCve > 0 ? 'var(--crit-bd)' : 'var(--safe-bd)'}`, padding:'2px 8px', borderRadius:6 }}>{diffCve > 0 ? '+' : ''}{diffCve} CVE</span>}{diffPkgs !== null && diffPkgs !== 0 && <span style={{ fontFamily:'var(--mono)', fontSize:11, fontWeight:700, color:diffPkgs > 0 ? 'var(--accent)' : 'var(--safe)', background:diffPkgs > 0 ? 'var(--low-bg)' : 'var(--safe-bg)', border:`1px solid ${diffPkgs > 0 ? 'var(--low-bd)' : 'var(--safe-bd)'}`, padding:'2px 8px', borderRadius:6 }}>{diffPkgs > 0 ? '+' : ''}{diffPkgs} pkgs</span>}{isLatest && <span style={{ fontSize:9, fontWeight:700, padding:'2px 8px', borderRadius:8, background:'var(--low-bg)', color:'var(--accent)', border:'1px solid var(--low-bd)' }}>LATEST</span>}</div></div>
      })}
    </div>
  )
}
