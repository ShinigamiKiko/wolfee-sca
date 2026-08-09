import { useEffect, useState } from 'react'
import {
  adminCreateTeam, adminUpdateTeam, adminDeleteTeam,
  adminGetProjectAcl, adminSetProjectAcl, fetchProjects,
} from '../../lib/api'
import { PermPicker } from './UsersTab'
import ActionButton from '../../components/ActionButton'
import ConfirmDialog from '../../components/ConfirmDialog'

export default function TeamsTab({ permissions, teams, onChanged }) {
  const [expanded, setExpanded] = useState(null)
  const [newName, setNewName] = useState('')
  const [err, setErr] = useState('')
  const [busy, setBusy] = useState(false)
  const [deleteTarget, setDeleteTarget] = useState(null)
  const [deleteBusy, setDeleteBusy] = useState(false)

  const create = async () => {
    setBusy(true)
    try {
      await adminCreateTeam({ name: newName.trim(), permissions: [] })
      setNewName('')
      setErr('')
      onChanged()
    } catch (ex) {
      setErr(ex.message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div>
      {err && <div className="login-err">{err}</div>}

      <div className="admin-toolbar">
        <input
          className="modal-input admin-toolbar__input"
          placeholder="New team name"
          value={newName}
          onChange={e => setNewName(e.target.value)}
          onKeyDown={e => e.key === 'Enter' && newName.trim() && create()}
        />
        <button className="btn btn-accent" disabled={busy || !newName.trim()} onClick={create}>+ Create team</button>
      </div>

      <div className="proj-list admin-table">
        <div className="admin-row admin-row--head admin-row--teams">
          <span>Team</span><span>Members</span><span>API keys</span><span>Permissions</span><span></span>
        </div>
        {teams.map(t => (
          <div key={t.id}>
            <div className="admin-row admin-row--teams" onClick={() => setExpanded(expanded === t.id ? null : t.id)} onKeyDown={event => { if (event.key === 'Enter' || event.key === ' ') { event.preventDefault(); setExpanded(expanded === t.id ? null : t.id) } }} role="button" tabIndex={0}>
              <span><b>{t.name}</b>{t.builtin && <span className="admin-badge admin-badge--warn">built-in</span>}</span>
              <span className="admin-dim">{t.memberCount}</span>
              <span className="admin-dim">{t.keyCount}</span>
              <span className="admin-dim">{(t.permissions || []).length} granted</span>
              <span className="admin-chev">{expanded === t.id ? '▲' : '▼'}</span>
            </div>
            {expanded === t.id && (
              <TeamEditor team={t} permissions={permissions} onChanged={onChanged} onError={setErr} onDeleteRequest={setDeleteTarget} />
            )}
          </div>
        ))}
      </div>
      <ConfirmDialog
        open={Boolean(deleteTarget)}
        title="Delete team?"
        message={deleteTarget ? `Delete “${deleteTarget.name}”? Its API keys stop working immediately.` : ''}
        confirmLabel="Delete team"
        danger
        busy={deleteBusy}
        onCancel={() => { if (!deleteBusy) setDeleteTarget(null) }}
        onConfirm={async () => {
          if (!deleteTarget) return
          setDeleteBusy(true)
          try { await adminDeleteTeam(deleteTarget.id); setDeleteTarget(null); onChanged() }
          catch (ex) { setErr(ex.message) }
          finally { setDeleteBusy(false) }
        }}
      />
    </div>
  )
}

function TeamEditor({ team, permissions, onChanged, onError, onDeleteRequest }) {
  const [perms, setPerms] = useState(team.permissions || [])
  const [busy, setBusy] = useState(false)

  const save = async () => {
    setBusy(true)
    try {
      await adminUpdateTeam(team.id, { permissions: perms })
      onChanged()
    } catch (ex) {
      onError(ex.message)
    } finally {
      setBusy(false)
    }
  }

  const remove = () => onDeleteRequest?.(team)

  return (
    <div className="admin-editor">
      <div className="admin-editor__grid">
        <div>
          <PermPicker permissions={permissions} value={perms} onChange={setPerms} note="Team permissions" />
          <div className="modal-label" style={{ marginTop: 12 }}>Members</div>
          {(team.members || []).length === 0 && <div className="admin-dim">No members</div>}
          {(team.members || []).map(m => (
            <div key={m.id} className="admin-member">{m.username}{m.fullname ? ` — ${m.fullname}` : ''}</div>
          ))}
          <div className="admin-dim" style={{ marginTop: 4 }}>
            Membership is managed from the Users tab.
          </div>
        </div>
        <ProjectAccessEditor team={team} onError={onError} />
      </div>
      <div className="admin-editor__acts">
        {!team.builtin && <ActionButton className="btn btn-danger" loading={busy} onClick={remove}>Delete team</ActionButton>}
        <ActionButton className="btn btn-accent" loading={busy} onClick={save}>Save permissions</ActionButton>
      </div>
    </div>
  )
}

function ProjectAccessEditor({ team, onError }) {
  const [rows, setRows] = useState(null)

  useEffect(() => {
    let cancelled = false
    ;(async () => {
      try {
        const projects = await fetchProjects()
        const acls = await Promise.all(
          projects.map(p => adminGetProjectAcl(p.uuid).catch(() => ({ teamIds: [] }))),
        )
        if (cancelled) return
        setRows(projects.map((p, i) => ({
          uuid: p.uuid,
          name: p.version ? `${p.name} ${p.version}` : p.name,
          teamIds: acls[i].teamIds || [],
          granted: (acls[i].teamIds || []).includes(team.id),
        })))
      } catch (ex) {
        if (!cancelled) { setRows([]); onError(ex.message) }
      }
    })()
    return () => { cancelled = true }
  }, [team.id, onError])

  const toggle = async row => {
    const nextTeamIds = row.granted
      ? row.teamIds.filter(id => id !== team.id)
      : [...row.teamIds, team.id]
    setRows(rs => rs.map(r => (r.uuid === row.uuid ? { ...r, granted: !r.granted, teamIds: nextTeamIds } : r)))
    try {
      await adminSetProjectAcl(row.uuid, nextTeamIds)
    } catch (ex) {
      onError(ex.message)
      setRows(rs => rs.map(r => (r.uuid === row.uuid ? { ...r, granted: row.granted, teamIds: row.teamIds } : r)))
    }
  }

  return (
    <div className="admin-perms">
      <div className="modal-label">Project access (portfolio ACL)</div>
      {rows === null && <div className="admin-dim">Loading projects…</div>}
      {rows !== null && rows.length === 0 && <div className="admin-dim">No projects yet</div>}
      {(rows || []).map(row => (
        <label key={row.uuid} className="admin-check">
          <input type="checkbox" checked={row.granted} onChange={() => toggle(row)} />
          {row.name}
        </label>
      ))}
    </div>
  )
}
