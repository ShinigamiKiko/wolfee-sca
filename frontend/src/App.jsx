import { useCallback, useEffect, useMemo, useState } from 'react'
import Nav           from './components/Nav'
import TopBar        from './components/TopBar'
import Modal         from './components/Modal'
import { useProjects } from './store/projects'
import { useAuth }     from './store/auth'
import Dashboard     from './pages/Dashboard'
import ProjectList   from './pages/ProjectList'
import ProjectDetail from './pages/ProjectDetail'
import VulnsGlobal   from './pages/VulnsGlobal'
import RulesPage     from './pages/Rules'
import Reports       from './pages/Reports'
import Login         from './pages/Login'
import AdminPage     from './pages/Admin'
import AmbientBackground from './components/AmbientBackground'

function buildPath(page, cid) {
  if (page === 'dashboard') return '/overview'
  if (page === 'vulns') return '/vulnerabilities'
  if (page === 'rules') return '/rules'
  if (page === 'reports') return '/reports'
  if (page === 'admin') return '/admin'
  if (page === 'detail' && cid) return `/project/${cid}`
  return '/'
}

function parsePath(pathname) {
  const p = pathname.replace(/\/+$/, '') || '/'
  if (p === '/overview') return { page: 'dashboard', cid: null }
  if (p === '/vulnerabilities') return { page: 'vulns', cid: null }
  if (p === '/rules') return { page: 'rules', cid: null }
  if (p === '/reports') return { page: 'reports', cid: null }
  if (p === '/admin') return { page: 'admin', cid: null }
  if (p.startsWith('/project/')) return { page: 'detail', cid: decodeURIComponent(p.slice('/project/'.length)) || null }
  return { page: 'list', cid: null }
}

export default function App() {
  const auth = useAuth()

  if (auth.loading) {
    return <div className="login-screen"><div className="admin-loading">Loading…</div></div>
  }
  if (!auth.user) {
    return <Login auth={auth} />
  }
  if (auth.forcePasswordChange) {
    return <Login auth={auth} mode="change" />
  }
  return <AppShell auth={auth} />
}

function AppShell({ auth }) {
  const store = useProjects()
  const initialRoute = useMemo(() => parsePath(window.location.pathname), [])
  const [page,  setPage]  = useState(initialRoute.page)
  const [cid,   setCid]   = useState(initialRoute.cid)
  const [modal, setModal] = useState(false)

  const project = store.projects.find(p => p.id === cid)
  const isAdmin = auth.can('ACCESS_MANAGEMENT')

  const crumb =
    page === 'dashboard' ? 'Overview'
    : page === 'vulns'   ? 'Vulnerabilities'
    : page === 'list'    ? 'Projects'
    : page === 'rules'   ? 'Rules'
    : page === 'reports' ? 'Reports'
    : page === 'admin'   ? 'Administration'
    : ''

  const navigate = useCallback((nextPage, nextCid = null, replace = false) => {
    setPage(nextPage)
    setCid(nextCid)
    const path = buildPath(nextPage, nextCid)
    if (replace) window.history.replaceState({}, '', path)
    else window.history.pushState({}, '', path)
  }, [])

  const onNav = dest => navigate(dest, null)
  const openProject = id => navigate('detail', id)
  const goBack      = () => navigate('list')

  useEffect(() => {
    const onPop = () => {
      const route = parsePath(window.location.pathname)
      setPage(route.page)
      setCid(route.cid)
    }
    window.addEventListener('popstate', onPop)
    return () => window.removeEventListener('popstate', onPop)
  }, [])

  useEffect(() => {
    if (page === 'admin' && !isAdmin) navigate('list', null, true)
  }, [page, isAdmin, navigate])

  useEffect(() => {
    if (page === 'detail' && !project && !store.loading) {
      fetch(`/api/v1/project/${cid}`)
        .then(r => r.ok ? r.json() : null)
        .then(ap => {
          if (!ap) { navigate('list', null, true); return }
          store.addProjectFromApi?.(ap)
        })
        .catch(() => navigate('list', null, true))
    }
  }, [page, project, store.loading, cid, navigate, store])

  useEffect(() => {
    const path = buildPath(page, cid)
    if (window.location.pathname !== path) {
      window.history.replaceState({}, '', path)
    }
  }, [page, cid])

  return (
    <div className="app">
      <AmbientBackground variant="app" />
      <Nav page={page} onNav={onNav} store={store} auth={auth}/>
      <div className="shell">
        <TopBar crumb={crumb} onNew={() => setModal(true)} page={page} project={project} auth={auth}/>
        <div className="content">
          <div className={`page${page==='dashboard'?' active':''}`}>
            <Dashboard store={store} onOpen={openProject}/>
          </div>
          <div className={`page${page==='list'?' active':''}`}>
              <ProjectList store={store} onOpen={openProject} auth={auth}/>
          </div>
          <div className={`page${page==='detail'?' active':''}`}>
            {page === 'detail' && (
              <ProjectDetail key={cid} store={store} pid={cid} onBack={goBack} auth={auth}/>
            )}
          </div>
          <div className={`page${page==='vulns'?' active page--flex':''}`}>
            <VulnsGlobal store={store}/>
          </div>
          <div className={`page${page==='rules'?' active':''}`}>
            <div className="pg"><RulesPage projects={store.projects} /></div>
          </div>
          <div className={`page${page==='reports'?' active':''}`}>
            {page==='reports' && <Reports store={store} onOpen={openProject}/>}
          </div>
          <div className={`page${page==='admin'?' active':''}`}>
            {page==='admin' && isAdmin && <AdminPage auth={auth}/>}
          </div>
        </div>
      </div>
      <Modal
        open={modal}
        onClose={() => setModal(false)}
         onCreate={name => {
           const p = store.addProject(name, created => openProject(created.id))
           return p
         }}
      />
    </div>
  )
}
