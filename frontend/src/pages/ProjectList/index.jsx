import { useId, useState, useEffect } from 'react'
import Pagination, { paginate } from '../../components/Pagination'
import ActionButton from '../../components/ActionButton'
import ConfirmDialog from '../../components/ConfirmDialog'
import { useAsyncAction } from '../../hooks/useAsyncAction'

const PAGE_SIZE_OPTIONS = [30, 60, 100]
const DEFAULT_PAGE_SIZE = 30

export default function ProjectList({ store, onOpen, auth }) {
  const { projects, loading, loadErr, deleteProject } = store
  const listId = useId()
  const total = projects.length
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(DEFAULT_PAGE_SIZE)
  const [deleteTarget, setDeleteTarget] = useState(null)
  const { run: runDelete, pending: deleting } = useAsyncAction(async project => {
    await deleteProject(project.id)
    setDeleteTarget(null)
  })

  useEffect(() => {
    const maxPage = Math.max(1, Math.ceil(total / pageSize))
    if (page > maxPage) setPage(maxPage)
  }, [total, page, pageSize])

  if (loading) return (
    <div className="pg">
      <div className="pg-head"><div><div className="pg-title">Projects</div></div></div>
      <div style={{ padding:'80px', textAlign:'center', fontSize:13, color:'var(--dim)' }}>
        Loading projects…
      </div>
    </div>
  )

  if (loadErr) return (
    <div className="pg">
      <div className="pg-head"><div><div className="pg-title">Projects</div></div></div>
      <div style={{ padding:'80px', textAlign:'center', fontSize:13, color:'var(--crit)', lineHeight:1.8 }}>
        ⚠ Cannot load projects<br/>
        <span style={{ fontSize:12, color:'var(--dim)' }}>{loadErr}</span><br/>
        <button className="btn btn-outline" style={{ marginTop:16 }} onClick={() => window.location.reload()}>
          Retry
        </button>
      </div>
    </div>
  )

  return (
    <div className="pg">
      <div className="pg-head">
        <div>
          <div className="pg-title">Projects</div>
          <div className="pg-sub">{total} project{total !== 1 ? 's' : ''}{total > 0 ? ' · click to open' : ''}</div>
        </div>
      </div>

      {total === 0 ? (
        <div style={{ padding:'80px', textAlign:'center', fontSize:13, color:'var(--dim)', lineHeight:1.8 }}>
          No projects yet<br />
          <span style={{ fontSize:12 }}>Click <b>+ New Project</b> in the top right to get started</span>
        </div>
      ) : (
        <>
        <div id={`${listId}-list`} className="proj-list proj-list--compact">
          <div className="proj-list-head">
            <span>Project</span>
            <span>Vulnerabilities</span>
            <span />
          </div>
          {paginate(projects, page, pageSize).pageItems.map((p, i) => {
            const scanning = p.st === 'scanning'
            const sevBadges = p.s
              ? [['C','b-c','Crit'],['H','b-h','High'],['M','b-m','Med'],['L','b-l','Low']]
                  .filter(([k]) => p.s[k] > 0)
                  .map(([k,cls,lbl]) => <span key={k} className={`badge ${cls}`}>{p.s[k]} {lbl}</span>)
              : scanning
                ? <span style={{fontSize:11,color:'var(--sub)'}}><span className="spin-ico">↻</span> {p.sp}</span>
                : <span style={{color:'var(--dim)'}}>—</span>
            const tc = p.t > 0 ? 'var(--crit)' : p.t === 0 ? 'var(--safe)' : 'var(--dim)'
            return (
              <div
                key={p.id}
                id={`proj-row-${p.id}`}
                className="prow"
                style={{ animationDelay:`${i*.05}s` }}
                onClick={() => onOpen(p.id)}
                onKeyDown={event => { if ((event.key === 'Enter' || event.key === ' ') && event.target === event.currentTarget) { event.preventDefault(); onOpen(p.id) } }}
                role="button"
                tabIndex={0}
              >
                <div>
                  <div className="prow-name" style={{display:'flex',alignItems:'center',gap:8}}>
                    {p.name}
                    {p.gate === 'block' && (
                      <span style={{fontSize:9,fontWeight:700,padding:'2px 6px',borderRadius:4,background:'rgba(224,40,74,.1)',color:'var(--crit)',border:'1px solid rgba(224,40,74,.25)'}}>BLOCKED</span>
                    )}
                  </div>
                  <div className="prow-meta">{p.pkgs > 0 ? `${p.pkgs} pkgs${p.sat ? ` · ${p.sat}` : ''}` : 'No SBOM'}</div>
                </div>
                <div style={{ display:'flex', gap:4, flexWrap:'wrap' }}>{sevBadges}</div>
                <div className="prow-acts" onClick={e => e.stopPropagation()}>
                  {auth?.can?.('PORTFOLIO_MANAGEMENT') && <ActionButton
                    className="act-btn"
                    permission="PORTFOLIO_MANAGEMENT"
                    can={auth.can}
                    onClick={() => setDeleteTarget(p)}
                    title="Delete project"
                    aria-label={`Delete ${p.name}`}
                  >✕</ActionButton>}
                </div>
              </div>
            )
          })}
        </div>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'flex-end', gap: 8, padding: '14px 8px 0', fontSize: 11, color: 'var(--dim)' }}>
          <span>Per page</span>
          <select
            value={pageSize}
            onChange={e => { setPageSize(Number(e.target.value)); setPage(1) }}
            style={{ height: 26, padding: '0 8px', border: '1px solid var(--border)', borderRadius: 6, background: 'var(--white)', fontFamily: 'var(--sans)', fontSize: 12, color: 'var(--text)', cursor: 'pointer', outline: 'none' }}
          >
            {PAGE_SIZE_OPTIONS.map(n => <option key={n} value={n}>{n}</option>)}
          </select>
        </div>
        <Pagination
          page={page}
          pageCount={Math.max(1, Math.ceil(total / pageSize))}
          total={total}
          pageSize={pageSize}
          onChange={setPage}
        />
        </>
      )}
      <ConfirmDialog
        open={Boolean(deleteTarget)}
        title="Delete project?"
        message={deleteTarget ? `Delete “${deleteTarget.name}”? This cannot be undone.` : ''}
        confirmLabel="Delete project"
        danger
        busy={deleting}
        onCancel={() => { if (!deleting) setDeleteTarget(null) }}
        onConfirm={() => runDelete(deleteTarget).catch(() => {})}
      />
    </div>
  )
}
