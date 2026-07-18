import { useEffect, useState } from 'react'
import {
  adminListUsers, adminCreateUser, adminUpdateUser, adminDeleteUser,
} from '../../lib/api'

export default function UsersTab({ auth, permissions, teams, onTeamsChanged }) {
  const [users, setUsers] = useState(null)
  const [expanded, setExpanded] = useState(null)
  const [creating, setCreating] = useState(false)
  const [err, setErr] = useState('')

  const load = () => {
    adminListUsers()
      .then(setUsers)
      .catch(ex => { setUsers([]); setErr(ex.message) })
  }
  useEffect(load, [])

  const onSaved = () => { setErr(''); load(); onTeamsChanged() }

  if (users === null) return <div className="admin-loading">Loading users…</div>

  return (
    <div>
      {err && <div className="login-err">{err}</div>}

      <div className="admin-toolbar">
        <button className="btn btn-accent" onClick={() => setCreating(c => !c)}>
          {creating ? 'Cancel' : '+ New User'}
        </button>
      </div>

      {creating && (
        <CreateUserForm
          permissions={permissions}
          teams={teams}
          onDone={() => { setCreating(false); onSaved() }}
          onError={setErr}
        />
      )}

      <div className="proj-list admin-table">
        <div className="admin-row admin-row--head">
          <span>User</span><span>Type</span><span>Teams</span><span>Status</span><span></span>
        </div>
        {users.map(u => (
          <div key={u.id}>
            <div className="admin-row" onClick={() => setExpanded(expanded === u.id ? null : u.id)}>
              <span>
                <b>{u.username}</b>
                {u.fullname && <span className="admin-dim"> — {u.fullname}</span>}
              </span>
              <span className="admin-dim">{u.type}</span>
              <span className="admin-dim">{(u.teams || []).join(', ') || '—'}</span>
              <span>
                {u.active
                  ? <span className="admin-badge admin-badge--ok">active</span>
                  : <span className="admin-badge admin-badge--off">disabled</span>}
                {u.forcePasswordChange && <span className="admin-badge admin-badge--warn">pwd change</span>}
              </span>
              <span className="admin-chev">{expanded === u.id ? '▲' : '▼'}</span>
            </div>
            {expanded === u.id && (
              <UserEditor
                user={u}
                self={auth.user?.id === u.id}
                permissions={permissions}
                teams={teams}
                onSaved={onSaved}
                onError={setErr}
              />
            )}
          </div>
        ))}
      </div>
    </div>
  )
}

function CreateUserForm({ permissions, teams, onDone, onError }) {
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [email, setEmail] = useState('')
  const [fullname, setFullname] = useState('')
  const [perms, setPerms] = useState([])
  const [teamIds, setTeamIds] = useState([])
  const [busy, setBusy] = useState(false)

  const submit = async () => {
    setBusy(true)
    try {
      await adminCreateUser({ username, password, email, fullname, permissions: perms, teamIds })
      onDone()
    } catch (ex) {
      onError(ex.message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="admin-editor admin-editor--create">
      <div className="admin-editor__grid">
        <div>
          <label className="modal-label">Username</label>
          <input className="modal-input" value={username} onChange={e => setUsername(e.target.value)} />
          <label className="modal-label">Password (min 8 chars)</label>
          <input className="modal-input" type="password" value={password} onChange={e => setPassword(e.target.value)} />
          <label className="modal-label">Email</label>
          <input className="modal-input" value={email} onChange={e => setEmail(e.target.value)} />
          <label className="modal-label">Full name</label>
          <input className="modal-input" value={fullname} onChange={e => setFullname(e.target.value)} />
        </div>
        <div>
          <PermPicker permissions={permissions} value={perms} onChange={setPerms} />
          <TeamPicker teams={teams} value={teamIds} onChange={setTeamIds} />
        </div>
      </div>
      <div className="admin-editor__acts">
        <button className="btn btn-accent" disabled={busy || !username.trim() || password.length < 8} onClick={submit}>
          Create user
        </button>
      </div>
    </div>
  )
}

function UserEditor({ user, self, permissions, teams, onSaved, onError }) {
  const [perms, setPerms] = useState(user.permissions || [])
  const [teamIds, setTeamIds] = useState(() =>
    teams.filter(t => (user.teams || []).includes(t.name)).map(t => t.id))
  const [active, setActive] = useState(user.active)
  const [newPassword, setNewPassword] = useState('')
  const [busy, setBusy] = useState(false)

  const save = async () => {
    setBusy(true)
    try {
      const patch = { active, permissions: perms, teamIds }
      if (newPassword) patch.newPassword = newPassword
      await adminUpdateUser(user.id, patch)
      onSaved()
    } catch (ex) {
      onError(ex.message)
    } finally {
      setBusy(false)
    }
  }

  const remove = async () => {
    if (!window.confirm(`Delete user "${user.username}"?`)) return
    setBusy(true)
    try {
      await adminDeleteUser(user.id)
      onSaved()
    } catch (ex) {
      onError(ex.message)
      setBusy(false)
    }
  }

  return (
    <div className="admin-editor">
      <div className="admin-editor__grid">
        <div>
          <PermPicker permissions={permissions} value={perms} onChange={setPerms} note="Direct permissions (team permissions add on top)" />
        </div>
        <div>
          <TeamPicker teams={teams} value={teamIds} onChange={setTeamIds} />
          <label className="admin-check admin-check--single">
            <input type="checkbox" checked={active} disabled={self} onChange={e => setActive(e.target.checked)} />
            Account active {self && <span className="admin-dim">(cannot disable yourself)</span>}
          </label>
          {user.type === 'MANAGED' && (
            <>
              <label className="modal-label">Reset password (forces change on next login)</label>
              <input className="modal-input" type="password" value={newPassword}
                placeholder="leave empty to keep current"
                onChange={e => setNewPassword(e.target.value)} />
            </>
          )}
        </div>
      </div>
      <div className="admin-editor__acts">
        {!self && <button className="btn btn-danger" disabled={busy} onClick={remove}>Delete</button>}
        <button className="btn btn-accent" disabled={busy} onClick={save}>Save changes</button>
      </div>
    </div>
  )
}

export function PermPicker({ permissions, value, onChange, note = 'Permissions' }) {
  const toggle = name => {
    onChange(value.includes(name) ? value.filter(p => p !== name) : [...value, name])
  }
  return (
    <div className="admin-perms">
      <div className="modal-label">{note}</div>
      {permissions.map(p => (
        <label key={p.name} className="admin-check" title={p.description}>
          <input type="checkbox" checked={value.includes(p.name)} onChange={() => toggle(p.name)} />
          {p.name}
        </label>
      ))}
    </div>
  )
}

export function TeamPicker({ teams, value, onChange }) {
  const toggle = id => {
    onChange(value.includes(id) ? value.filter(t => t !== id) : [...value, id])
  }
  return (
    <div className="admin-perms">
      <div className="modal-label">Teams</div>
      {teams.length === 0 && <div className="admin-dim">No teams yet</div>}
      {teams.map(t => (
        <label key={t.id} className="admin-check">
          <input type="checkbox" checked={value.includes(t.id)} onChange={() => toggle(t.id)} />
          {t.name}{t.builtin ? ' ★' : ''}
        </label>
      ))}
    </div>
  )
}
