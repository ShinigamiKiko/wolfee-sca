export default function ScanRow({ scan, isActive, isLatest, prevScan, onClick, onDelete }) {
  const scannerLabel = scan.scanner
  const SEV = { C: '#e0284a', H: '#d45a0a', M: '#b88a00', L: '#1a5fff' }
  const diffCve = isLatest && prevScan != null && scan.t != null && prevScan.t != null ? (scan.t || 0) - (prevScan.t || 0) : null
  const diffPkgs = isLatest && prevScan != null ? (scan.pkgs || 0) - (prevScan.pkgs || 0) : null

  const dt = scan.at instanceof Date ? scan.at : new Date(scan.at)
  const dateStr = dt.toLocaleDateString('en', { year: 'numeric', month: '2-digit', day: '2-digit' }).replace(/\//g, '-') + '  ' + dt.toLocaleTimeString('en', { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false })

  return (
    <div onClick={onClick} style={{ display: 'grid', gridTemplateColumns: '220px 80px 1fr auto', alignItems: 'center', gap: 20, padding: '14px 20px', borderBottom: '1px solid var(--border)', cursor: 'pointer', background: isActive ? 'rgba(26,95,255,.04)' : 'var(--white)', borderLeft: `3px solid ${isActive ? 'var(--accent)' : 'transparent'}`, transition: 'all .13s' }} onMouseEnter={e => { e.currentTarget.style.background = 'var(--bg)'; e.currentTarget.style.borderLeftColor = 'var(--border2)' }} onMouseLeave={e => { e.currentTarget.style.background = isActive ? 'rgba(26,95,255,.04)' : 'var(--white)'; e.currentTarget.style.borderLeftColor = isActive ? 'var(--accent)' : 'transparent' }}>
      <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
        <span style={{ fontFamily: 'var(--mono)', fontSize: 12, color: isActive ? 'var(--accent)' : 'var(--ink)', fontWeight: isActive ? 600 : 500 }}>{dateStr}</span>
        {scannerLabel && <span style={{ fontSize: 10, color: 'var(--dim)', fontFamily: 'var(--mono)', background: 'var(--bg)', border: '1px solid var(--border)', borderRadius: 4, padding: '1px 6px', display: 'inline-block', whiteSpace: 'nowrap', overflow: 'hidden', textOverflow: 'ellipsis', maxWidth: 200, alignSelf: 'flex-start' }}>{scannerLabel}</span>}
      </div>
      <span style={{ fontSize: 12, color: 'var(--sub)', fontFamily: 'var(--mono)' }}>{scan.pkgs} pkgs</span>
      <div style={{ display: 'flex', alignItems: 'center', gap: 12, flexWrap: 'wrap' }}>
        {scan.t != null ? (scan.t > 0 ? <><span style={{ fontFamily: 'var(--mono)', fontSize: 13, fontWeight: 700, color: 'var(--crit)', minWidth: 60 }}>{scan.t} CVE</span><div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>{scan.s?.C > 0 && <span style={{ fontSize: 12, fontWeight: 600, color: SEV.C }}>{scan.s.C} Critical</span>}{scan.s?.H > 0 && <span style={{ fontSize: 12, fontWeight: 600, color: SEV.H }}>{scan.s.H} High</span>}{scan.s?.M > 0 && <span style={{ fontSize: 12, fontWeight: 600, color: SEV.M }}>{scan.s.M} Medium</span>}{scan.s?.L > 0 && <span style={{ fontSize: 12, fontWeight: 600, color: SEV.L }}>{scan.s.L} Low</span>}</div></> : <span style={{ fontSize: 12, color: 'var(--safe)', fontWeight: 600 }}>✓ No CVEs found</span>) : <span style={{ fontSize: 12, color: 'var(--dim)', fontStyle: 'italic' }}>Not scanned yet — click to view SBOM</span>}
      </div>
      <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexShrink: 0 }}>
        {isLatest && diffCve !== null && diffCve !== 0 && <span style={{ fontFamily: 'var(--mono)', fontSize: 11, fontWeight: 700, padding: '3px 9px', borderRadius: 6, color: diffCve > 0 ? SEV.C : '#0a9e7e', background: diffCve > 0 ? 'rgba(224,40,74,.08)' : 'rgba(10,158,126,.08)', border: `1px solid ${diffCve > 0 ? 'rgba(224,40,74,.2)' : 'rgba(10,158,126,.2)'}` }}>{diffCve > 0 ? '+' : ''}{diffCve} CVE</span>}
        {isLatest && diffPkgs !== null && diffPkgs !== 0 && <span style={{ fontFamily: 'var(--mono)', fontSize: 11, fontWeight: 700, padding: '3px 9px', borderRadius: 6, color: diffPkgs > 0 ? 'var(--accent)' : '#0a9e7e', background: diffPkgs > 0 ? 'rgba(26,95,255,.08)' : 'rgba(10,158,126,.08)', border: `1px solid ${diffPkgs > 0 ? 'rgba(26,95,255,.2)' : 'rgba(10,158,126,.2)'}` }}>{diffPkgs > 0 ? '+' : ''}{diffPkgs} pkgs</span>}
        {scan.gate === 'block' && <span title="Quality gate failed for this SBOM" style={{ fontSize: 9, fontWeight: 700, padding: '3px 9px', borderRadius: 8, background: 'rgba(224,40,74,.1)', color: 'var(--crit)', border: '1px solid rgba(224,40,74,.25)', letterSpacing: '.05em' }}>BLOCKED</span>}
        {isLatest && <span style={{ fontSize: 9, fontWeight: 700, padding: '3px 9px', borderRadius: 8, background: 'rgba(26,95,255,.1)', color: 'var(--accent)', border: '1px solid rgba(26,95,255,.2)', letterSpacing: '.05em' }}>LATEST</span>}
        {scan.bomUUID && (
          <a
            href={`/api/v1/bom/id/${encodeURIComponent(scan.bomUUID)}?download=1`}
            title="Download SBOM"
            aria-label="Download SBOM"
            onClick={(e) => e.stopPropagation()}
            style={{
              marginLeft: 4, flexShrink: 0,
              width: 20, height: 20,
              borderRadius: 6,
              border: '1px solid var(--border)',
              background: 'transparent',
              color: 'var(--sub)',
              fontSize: 12, fontWeight: 800, lineHeight: 1,
              cursor: 'pointer',
              display: 'grid', placeItems: 'center',
              textDecoration: 'none',
            }}
          >↓</a>
        )}
        <button type="button" title="Delete SBOM" aria-label="Delete SBOM" onClick={(e) => { e.stopPropagation(); onDelete?.() }} style={{ marginLeft: 4, flexShrink: 0, width: 20, height: 20, borderRadius: 6, border: '1px solid rgba(224,40,74,.22)', background: 'transparent', color: 'var(--crit)', fontSize: 12, fontWeight: 800, lineHeight: 1, cursor: 'pointer', display: 'grid', placeItems: 'center' }}>✕</button>
      </div>
    </div>
  )
}
