export default function TopBar({ crumb, onNew, page, project, auth }) {
  const isDetail = page === 'detail' && project

  return (
    <header className="topbar">
      {isDetail ? (
        <>
          <span className="tb-crumb" style={{fontWeight:500,color:'var(--sub)'}}>Projects</span>
          <div className="tb-sep"/>
          <span className="tb-crumb"><b>{project.name}</b></span>
          {project.pkgs > 0 && (
            <>
              <div className="tb-sep"/>
              <span className="tb-meta">{project.pkgs} packages{project.sat ? ` · ${project.sat}` : ''}</span>
            </>
          )}
        </>
      ) : (
        <span className="tb-crumb" dangerouslySetInnerHTML={{__html: crumb}}/>
      )}
      <div className="tb-right">
        {page === 'list' && auth?.can?.('PORTFOLIO_MANAGEMENT') && (
          <button className="btn btn-accent" onClick={onNew}>+ New Project</button>
        )}
        {auth?.user && (
          <div className="tb-user">
            <span className="tb-user__name" title={(auth.user.teams || []).join(', ') || undefined}>
              {auth.user.username}
            </span>
            <button className="btn btn-outline" onClick={auth.logout}>Sign out</button>
          </div>
        )}
      </div>
    </header>
  )
}
