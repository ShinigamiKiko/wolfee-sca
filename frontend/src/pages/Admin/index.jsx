import { useEffect, useState } from 'react'
import './_admin.scss'
import { adminListPermissions, adminListTeams } from '../../lib/api'
import UsersTab from './UsersTab'
import TeamsTab from './TeamsTab'
import ApiKeysTab from './ApiKeysTab'

const TABS = [
  { key: 'users', label: 'Users' },
  { key: 'teams', label: 'Teams & Access' },
  { key: 'keys',  label: 'API Keys' },
]

export default function AdminPage({ auth }) {
  const [tab, setTab] = useState('users')
  const [permissions, setPermissions] = useState([])
  const [teams, setTeams] = useState([])
  const [teamsVersion, setTeamsVersion] = useState(0)

  useEffect(() => {
    adminListPermissions().then(setPermissions).catch(() => setPermissions([]))
  }, [])

  useEffect(() => {
    adminListTeams().then(setTeams).catch(() => setTeams([]))
  }, [teamsVersion])

  const reloadTeams = () => setTeamsVersion(v => v + 1)

  return (
    <div className="pg admin">
      <h2 className="admin-title">Administration</h2>
      <div className="admin-sub">Users, teams, permissions, portfolio access and API keys</div>

      <div className="admin-tabs">
        {TABS.map(t => (
          <button
            key={t.key}
            className={`admin-tab${tab === t.key ? ' on' : ''}`}
            onClick={() => setTab(t.key)}
          >{t.label}</button>
        ))}
      </div>

      {tab === 'users' && <UsersTab auth={auth} permissions={permissions} teams={teams} onTeamsChanged={reloadTeams} />}
      {tab === 'teams' && <TeamsTab permissions={permissions} teams={teams} onChanged={reloadTeams} />}
      {tab === 'keys'  && <ApiKeysTab teams={teams} />}
    </div>
  )
}
