export default function Nav({ page, onNav, store, auth }) {
  const projects = store?.projects || []
  const totalVulns = projects.reduce((n, p) => n + (p.t || 0), 0)
  const totalKev   = projects.reduce((n, p) => n + (p.scanResults||[]).reduce((k,sr)=>(sr.vulns||[]).reduce((kk,v)=>kk+(v.inKev?1:0),k),0), 0)
  const totalPoc   = projects.reduce((n, p) => n + (p.scanResults||[]).reduce((k,sr)=>(sr.vulns||[]).reduce((kk,v)=>kk+(v.pocs?.length?1:0),k),0), 0)
  const critCount  = projects.reduce((n, p) => n + (p.s?.C || 0), 0)
  const showThreat = critCount > 0 || totalVulns > 0

  const ITEMS = [
    { label:'Overview',        page:'dashboard',                 active: page==='dashboard' },
    { label:'Projects',        page:'list',                      active: page==='list'||page==='detail' },
    { label:'Vulnerabilities', page:'vulns', badge:totalVulns||null, active: page==='vulns' },
    { label:'Rules',           page:'rules',                     active: page==='rules' },
    { label:'Reports',         page:'reports',                   active: page==='reports' },
  ]

  const ICONS = {
    Overview: <svg width="15" height="15" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round"><rect x="2" y="2" width="7" height="7" rx="1.5"/><rect x="11" y="2" width="7" height="7" rx="1.5"/><rect x="2" y="11" width="7" height="7" rx="1.5"/><rect x="11" y="11" width="7" height="7" rx="1.5"/></svg>,
    Projects: <svg width="15" height="15" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round"><rect x="3" y="3" width="14" height="3" rx="1"/><rect x="3" y="9" width="14" height="3" rx="1"/><rect x="3" y="15" width="8" height="3" rx="1"/></svg>,
    Vulnerabilities: <svg width="15" height="15" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round"><path d="M10 2L3 6v4c0 4 3.5 7 7 8 3.5-1 7-4 7-8V6z"/><path d="M10 8v3M10 13.5v.5" strokeWidth="2.2"/></svg>,
    Reports: <svg width="15" height="15" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round"><path d="M5 2h7l4 4v12H5V2z"/><path d="M12 2v4h4"/><path d="M7 9h6M7 12h4"/></svg>,
    Rules: <svg width="15" height="15" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round"><path d="M10 2L3 6v4c0 4 3.5 7 7 8 3.5-1 7-4 7-8V6z"/><path d="M7 10l2 2 4-4"/></svg>,
    Settings: <svg width="15" height="15" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round"><circle cx="10" cy="10" r="2.5"/><path d="M10 2v2M10 16v2M2 10h2M16 10h2M4.93 4.93l1.41 1.41M13.66 13.66l1.41 1.41M4.93 15.07l1.41-1.41M13.66 6.34l1.41-1.41"/></svg>,
  }

  return (
    <nav className="nav">
      <div className="nav-brand">
        <img className="nav-logo" src="/wolfee-logo.png" alt="Wolfee SCA" />
      </div>

      <div className="nav-items">
        {ITEMS.map(item => (
          <button
            key={item.label}
            className={`nav-ico${item.active?' on':''}${item.disabled?' disabled':''}`}
            onClick={() => item.page && onNav(item.page)}
          >
            {ICONS[item.label]}
            <span className="nav-label">{item.label}</span>
            {item.badge ? <span className="nav-badge">{item.badge}</span> : null}
          </button>
        ))}

        <div className="nav-sep"/>

        {auth?.can?.('ACCESS_MANAGEMENT') && (
          <button
            className={`nav-ico${page === 'admin' ? ' on' : ''}`}
            onClick={() => onNav('admin')}
          >
            {ICONS.Settings}
            <span className="nav-label">Settings</span>
          </button>
        )}
      </div>

      {showThreat && (
        <div className="nav-threat" onClick={() => onNav('vulns')}>
          <div className="nav-threat-hd">
            <div className="nav-threat-dot"/>
            <div className="nav-threat-title">Active threats</div>
          </div>
          {critCount > 0 && (
            <div className="nav-threat-row">
              <span className="nav-threat-key">Critical CVEs</span>
              <span className="nav-threat-val" style={{color:'var(--crit)'}}>{critCount}</span>
            </div>
          )}
          {totalKev > 0 && (
            <div className="nav-threat-row">
              <span className="nav-threat-key">CISA KEV</span>
              <span className="nav-threat-val" style={{color:'var(--high)'}}>{totalKev}</span>
            </div>
          )}
          {totalPoc > 0 && (
            <div className="nav-threat-row">
              <span className="nav-threat-key">Public PoC</span>
              <span className="nav-threat-val" style={{color:'var(--med)'}}>{totalPoc}</span>
            </div>
          )}
          {totalVulns > 0 && (
            <div className="nav-threat-row">
              <span className="nav-threat-key">Total CVEs</span>
              <span className="nav-threat-val" style={{color:'var(--sub)'}}>{totalVulns}</span>
            </div>
          )}
        </div>
      )}
    </nav>
  )
}
