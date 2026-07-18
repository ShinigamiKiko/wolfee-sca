import { useEffect } from 'react'
import PkgInfo from './PkgInfo'
import { COL } from './utils'

export default function LibModal({ pkg, project, onClose }) {
  useEffect(() => {
    const onKey = (e) => { if (e.key === 'Escape') onClose() }
    document.addEventListener('keydown', onKey)
    return () => document.removeEventListener('keydown', onKey)
  }, [onClose])

  return (
    <div
      style={{ position: 'fixed', inset: 0, zIndex: 1100, display: 'flex', alignItems: 'center', justifyContent: 'center', background: 'rgba(0,0,0,.45)', backdropFilter: 'blur(2px)' }}
      onClick={e => { if (e.target === e.currentTarget) onClose() }}
    >
      <div style={{ background: 'var(--bg, #f4f5f7)', border: '1px solid var(--border)', borderRadius: 14, boxShadow: '0 16px 60px rgba(0,0,0,.25)', width: 'min(680px, 95vw)', maxHeight: '88vh', display: 'flex', flexDirection: 'column', overflow: 'hidden' }}>

        <div style={{ display: 'flex', alignItems: 'center', gap: 10, padding: '14px 20px', background: 'var(--white)', borderBottom: '1px solid var(--border)', flexShrink: 0 }}>
          <div style={{ width: 4, borderRadius: 2, alignSelf: 'stretch', minHeight: 28, flexShrink: 0, background: COL[pkg.topSev] || 'var(--dim)' }} />
          <div style={{ flex: 1, minWidth: 0 }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
              <span style={{ fontSize: 16, fontWeight: 800, letterSpacing: '-.3px' }}>{pkg.pkg}</span>
              <span style={{ fontFamily: 'var(--mono)', fontSize: 13, color: 'var(--sub)' }}>{pkg.ver}</span>
              {pkg.toxic?.found && <span style={{ fontSize: 9, fontWeight: 700, padding: '2px 7px', borderRadius: 4, background: 'rgba(208,64,96,.1)', color: 'var(--crit)', border: '1px solid rgba(208,64,96,.3)' }}>Toxic</span>}
              {pkg.malware?.found && <span style={{ fontSize: 9, fontWeight: 700, padding: '2px 7px', borderRadius: 4, background: 'rgba(224,40,74,.14)', color: 'var(--crit)', border: '1px solid var(--crit)' }}>Malware</span>}
            </div>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexShrink: 0 }}>
            <span style={{ fontSize: 10, fontWeight: 700, padding: '2px 7px', borderRadius: 4, background: pkg.rel === 'direct' ? 'rgba(42,106,170,.1)' : 'var(--card)', color: pkg.rel === 'direct' ? 'var(--low)' : 'var(--dim)', border: pkg.rel === 'direct' ? 'none' : '1px solid var(--border)' }}>{pkg.rel || '—'}</span>
            <button onClick={onClose} style={{ border: 'none', background: 'none', cursor: 'pointer', fontSize: 18, color: 'var(--dim)', lineHeight: 1, padding: '2px 4px', borderRadius: 4, display: 'flex', alignItems: 'center' }}>✕</button>
          </div>
        </div>

        <div style={{ overflowY: 'auto', flex: 1 }}>
          <PkgInfo pkg={pkg} project={project} />
        </div>
      </div>
    </div>
  )
}
