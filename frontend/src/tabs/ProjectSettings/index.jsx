import { useEffect, useMemo, useRef, useState } from 'react'
import { deleteProjectBranch, fetchProjectGovernance, saveProjectGovernance } from '../../lib/api'
import './styles.scss'

const PERMISSION_META = {
  BROWSE: { label: 'Browse', desc: 'View project, branches, SBOMs and metrics', global: 'VIEW_PORTFOLIO' },
  SCAN: { label: 'Scan', desc: 'Upload results and trigger rescans', global: 'BOM_UPLOAD' },
  TRIAGE: { label: 'Triage', desc: 'Change finding analysis and triage state', global: 'VIEW_VULNERABILITY + VULNERABILITY_ANALYSIS' },
  MANAGE_POLICY: { label: 'Policy', desc: 'Edit project policies and thresholds', global: 'VIEW_PORTFOLIO + POLICY_MANAGEMENT' },
  MANAGE_BRANCHES: { label: 'Branches', desc: 'Create and delete non-default branches', global: 'BOM_UPLOAD + PORTFOLIO_MANAGEMENT' },
  ADMIN: { label: 'Admin', desc: 'Manage project settings and team grants', global: 'VIEW_PORTFOLIO + ACCESS_MANAGEMENT' },
}

const ROLES = {
  Viewer: ['BROWSE'],
  Scanner: ['BROWSE', 'SCAN'],
  Analyst: ['BROWSE', 'TRIAGE'],
  Maintainer: ['BROWSE', 'SCAN', 'TRIAGE', 'MANAGE_POLICY', 'MANAGE_BRANCHES'],
  Admin: ['BROWSE', 'SCAN', 'TRIAGE', 'MANAGE_POLICY', 'MANAGE_BRANCHES', 'ADMIN'],
}

const RETENTION_OPTIONS = [
  ['', 'Forever'], ['1', '1 day'], ['5', '5 days'], ['15', '15 days'], ['30', '30 days'],
]

const RESCAN_OPTIONS = [
  ['', 'Off'], ['5', 'Every 5 hours'], ['12', 'Every 12 hours'], ['24', 'Every 1 day'],
  ['120', 'Every 5 days'], ['360', 'Every 15 days'], ['720', 'Every 30 days'],
]

const sameSet = (a = [], b = []) => a.length === b.length && a.every(value => b.includes(value))
const roleFor = permissions => Object.entries(ROLES).find(([, value]) => sameSet(value, permissions))?.[0] || 'Custom'
const activity = branch => branch.lastActivityAt || branch.createdAt
const formatDate = value => {
  if (!value) return 'Unknown'
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return 'Unknown'

  try {
    return new Intl.DateTimeFormat(undefined, {
      year: 'numeric',
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
      timeZoneName: 'short',
    }).format(date)
  } catch {
    return date.toISOString().replace('T', ' ').replace('.000Z', ' UTC')
  }
}
const plural = (count, one, many = `${one}s`) => `${count} ${count === 1 ? one : many}`

const normalizeGrants = grants => (grants || [])
  .filter(grant => grant.permissions?.length)
  .map(grant => ({ ...grant, permissions: [...grant.permissions].sort() }))
  .sort((a, b) => a.teamId - b.teamId)

const draftKey = (retention, rescanIntervalHours, grants) => JSON.stringify({ retention, rescanIntervalHours, grants: normalizeGrants(grants).map(({ teamId, permissions }) => ({ teamId, permissions })) })

function friendlyError(error, action) {
  const message = String(error?.message || '')
  if (/403|forbidden|denied/i.test(message)) return `You no longer have permission to ${action}. Refresh the page or ask an access administrator.`
  if (/network|fetch/i.test(message)) return `Wolfee could not ${action}. Check the server connection and try again.`
  return message || `Wolfee could not ${action}. Try again.`
}

export default function ProjectSettings({ projectUuid, branches: projectBranches, selectedBranch, onBranchDeleted, onDirtyChange }) {
  const [model, setModel] = useState(null)
  const [baseline, setBaseline] = useState('')
  const [retention, setRetention] = useState('')
  const [rescanIntervalHours, setRescanIntervalHours] = useState('')
  const [grants, setGrants] = useState([])
  const [expandedTeams, setExpandedTeams] = useState(() => new Set())
  const [teamFilter, setTeamFilter] = useState('')
  const [bulkRole, setBulkRole] = useState('')
  const [saving, setSaving] = useState(false)
  const [deletingBranch, setDeletingBranch] = useState('')
  const [confirmBranch, setConfirmBranch] = useState(null)
  const [confirmName, setConfirmName] = useState('')
  const [message, setMessage] = useState('')
  const [error, setError] = useState('')
  const [loadAttempt, setLoadAttempt] = useState(0)
  const dialogRef = useRef(null)
  const confirmInputRef = useRef(null)

  const applyModel = data => {
    const nextRetention = data.branchRetentionDays == null ? '' : String(data.branchRetentionDays)
    const nextRescanInterval = data.rescanIntervalHours == null ? '' : String(data.rescanIntervalHours)
    const ceilings = new Map((data.teams || []).map(team => [team.id, team.builtin ? data.permissions : (team.projectPermissionCeiling || [])]))
    const nextGrants = normalizeGrants((data.grants || []).map(grant => ({
      ...grant,
      permissions: (grant.permissions || []).filter(permission => (ceilings.get(grant.teamId) || []).includes(permission)),
    })))
    setModel(data)
    setRetention(nextRetention)
    setRescanIntervalHours(nextRescanInterval)
    setGrants(nextGrants)
    setBaseline(draftKey(nextRetention, nextRescanInterval, nextGrants))
    setExpandedTeams(new Set(nextGrants.filter(grant => roleFor(grant.permissions) === 'Custom').map(grant => grant.teamId)))
  }

  useEffect(() => {
    const controller = new AbortController()
    setModel(null)
    setError('')
    fetchProjectGovernance(projectUuid, controller.signal)
      .then(applyModel)
      .catch(ex => ex.name !== 'AbortError' && setError(friendlyError(ex, 'load project settings')))
    return () => controller.abort()
  }, [projectUuid, loadAttempt])

  const teams = model?.teams || []
  const permissions = model?.permissions || Object.keys(PERMISSION_META)
  const grantByTeam = useMemo(() => new Map(grants.map(grant => [grant.teamId, grant])), [grants])
  const currentDraftKey = useMemo(() => draftKey(retention, rescanIntervalHours, grants), [retention, rescanIntervalHours, grants])
  const dirty = Boolean(model && baseline && currentDraftKey !== baseline)

  const changeCount = useMemo(() => {
    if (!model || !baseline) return 0
    const original = JSON.parse(baseline)
    let count = original.retention === retention ? 0 : 1
    if (original.rescanIntervalHours !== rescanIntervalHours) count += 1
    const before = new Map(original.grants.map(grant => [grant.teamId, JSON.stringify(grant.permissions)]))
    const after = new Map(normalizeGrants(grants).map(grant => [grant.teamId, JSON.stringify(grant.permissions)]))
    new Set([...before.keys(), ...after.keys()]).forEach(teamId => { if (before.get(teamId) !== after.get(teamId)) count += 1 })
    return count
  }, [model, baseline, retention, rescanIntervalHours, grants])

  useEffect(() => { onDirtyChange?.(dirty) }, [dirty, onDirtyChange])
  useEffect(() => () => onDirtyChange?.(false), [onDirtyChange])
  useEffect(() => {
    const warn = event => { if (dirty) { event.preventDefault(); event.returnValue = '' } }
    window.addEventListener('beforeunload', warn)
    return () => window.removeEventListener('beforeunload', warn)
  }, [dirty])

  useEffect(() => {
    const dialog = dialogRef.current
    if (confirmBranch && dialog && !dialog.open) {
      dialog.showModal()
      requestAnimationFrame(() => confirmInputRef.current?.focus())
    }
    if (!confirmBranch && dialog?.open) dialog.close()
  }, [confirmBranch])

  const ceilingFor = team => team.builtin ? permissions : (team.projectPermissionCeiling || [])
  const roleSupported = (team, role) => ROLES[role].every(permission => ceilingFor(team).includes(permission))

  const setRole = (team, role) => {
    if (role === 'None') {
      setGrants(current => current.filter(grant => grant.teamId !== team.id))
      return
    }
    const next = { teamId: team.id, teamName: team.name, permissions: [...ROLES[role]] }
    setGrants(current => [...current.filter(grant => grant.teamId !== team.id), next])
  }

  const togglePermission = (team, permission) => {
    const current = grantByTeam.get(team.id) || { teamId: team.id, teamName: team.name, permissions: [] }
    const nextPermissions = current.permissions.includes(permission)
      ? current.permissions.filter(value => value !== permission)
      : [...current.permissions, permission]
    setGrants(all => [
      ...all.filter(grant => grant.teamId !== team.id),
      ...(nextPermissions.length ? [{ ...current, permissions: nextPermissions }] : []),
    ])
  }

  const discard = () => {
    if (!model) return
    const original = JSON.parse(baseline)
    setRetention(original.retention)
    setRescanIntervalHours(original.rescanIntervalHours)
    setGrants(normalizeGrants(original.grants))
    setMessage('Unsaved changes discarded.')
    setError('')
  }

  const save = async () => {
    if (!dirty || saving) return
    setSaving(true); setError(''); setMessage('')
    try {
      const payload = {
        branchRetentionDays: retention === '' ? null : Number(retention),
        rescanIntervalHours: rescanIntervalHours === '' ? null : Number(rescanIntervalHours),
        grants: normalizeGrants(grants).map(({ teamId, permissions: values }) => ({ teamId, permissions: values })),
      }
      const data = await saveProjectGovernance(projectUuid, payload)
      const savedCount = changeCount
      applyModel(data)
      setMessage(`Saved ${plural(savedCount, 'change')}. Revision ${data.revision || 1} is now active.`)
    } catch (ex) {
      setError(friendlyError(ex, 'save project settings'))
    } finally { setSaving(false) }
  }

  useEffect(() => {
    const shortcut = event => {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 's' && dirty) {
        event.preventDefault()
        save()
      }
    }
    window.addEventListener('keydown', shortcut)
    return () => window.removeEventListener('keydown', shortcut)
  }, [dirty, saving, currentDraftKey])

  const visibleTeams = useMemo(() => {
    const query = teamFilter.trim().toLowerCase()
    return query ? teams.filter(team => team.name.toLowerCase().includes(query)) : teams
  }, [teams, teamFilter])

  const applyBulkRole = () => {
    if (!bulkRole) return
    visibleTeams.filter(team => !team.builtin && roleSupported(team, bulkRole)).forEach(team => setRole(team, bulkRole))
    setMessage(`Applied ${bulkRole} to compatible filtered teams. Review and save the changes.`)
  }

  const enrichedBranches = model?.branches?.length ? model.branches : projectBranches
  const retentionPreview = useMemo(() => {
    if (retention === '') return { text: 'Automatic cleanup is off. All branches are retained until they are deleted manually.' }
    const cutoff = Date.now() - Number(retention) * 86400000
    const candidates = (enrichedBranches || []).filter(branch => !branch.isDefault && !branch.activeScans)
    const eligible = candidates.filter(branch => new Date(activity(branch)).getTime() <= cutoff)
    const future = candidates.map(branch => new Date(activity(branch)).getTime() + Number(retention) * 86400000).filter(value => value > Date.now()).sort((a, b) => a - b)[0]
    return {
      text: `${plural(eligible.length, 'branch', 'branches')} would qualify now. Cleanup checks run hourly.${future ? ` Next candidate: ${formatDate(future)}.` : ''}`,
    }
  }, [retention, enrichedBranches])

  const beginDelete = branch => { setConfirmName(''); setConfirmBranch(branch); setError(''); setMessage('') }
  const closeDelete = () => { setConfirmBranch(null); setConfirmName('') }
  const removeBranch = async () => {
    if (!confirmBranch || confirmName !== confirmBranch.name) return
    setDeletingBranch(confirmBranch.name); setError('')
    try {
      await deleteProjectBranch(projectUuid, confirmBranch.name)
      const deletedName = confirmBranch.name
      setModel(current => ({ ...current, branches: (current.branches || []).filter(branch => branch.name !== deletedName) }))
      closeDelete()
      onBranchDeleted?.(deletedName)
      setMessage(`Branch ${deletedName} and its stored history were deleted.`)
    } catch (ex) {
      setError(friendlyError(ex, `delete branch ${confirmBranch.name}`))
    } finally { setDeletingBranch('') }
  }

  if (error && !model) return (
    <div className="project-settings project-settings--state" role="alert">
      <strong>Project settings are unavailable</strong><span>{error}</span>
      <button className="btn btn-outline" onClick={() => setLoadAttempt(value => value + 1)}>Retry</button>
    </div>
  )
  if (!model) return <div className="project-settings project-settings--state" role="status"><strong>Loading project settings…</strong><span>Reading access grants and branch policy.</span></div>

  return (
    <div className="project-settings">
      <header className="project-settings__actionbar">
        <div className="project-settings__heading">
          <h2>Project governance</h2>
          <p>Control branch lifecycle and effective team access for this project.</p>
          {model.updatedAt && <span className="project-settings__audit">Revision {model.revision} · saved by {model.updatedBy || 'system'} · {formatDate(model.updatedAt)}</span>}
        </div>
        <div className="project-settings__actions">
          <span className={`project-settings__dirty${dirty ? ' is-dirty' : ''}`}>{dirty ? plural(changeCount, 'unsaved change') : 'All changes saved'}</span>
          <button className="btn btn-outline" disabled={!dirty || saving} onClick={discard}>Discard</button>
          <button className="btn btn-accent" disabled={!dirty || saving} onClick={save}>{saving ? 'Saving…' : dirty ? `Save ${plural(changeCount, 'change')}` : 'Saved'}</button>
        </div>
      </header>

      {error && <div className="project-settings__alert project-settings__alert--error" role="alert"><strong>Action failed.</strong><span>{error}</span><button onClick={() => setError('')} aria-label="Dismiss error">×</button></div>}
      {message && <div className="project-settings__alert project-settings__alert--ok" role="status"><span>{message}</span><button onClick={() => setMessage('')} aria-label="Dismiss message">×</button></div>}

      <section className="project-settings__section" aria-labelledby="retention-title">
        <div className="project-settings__section-head">
          <div><h3 id="retention-title">Inactive branch retention</h3><p>Default branches and branches with active scans are always protected.</p></div>
        </div>
        <div className="retention-control">
          <label htmlFor="branch-retention">Delete inactive branches after</label>
          <select id="branch-retention" value={retention} disabled={saving} onChange={event => setRetention(event.target.value)}>
            {RETENTION_OPTIONS.map(([value, label]) => <option value={value} key={label}>{label}</option>)}
          </select>
          <p className="retention-preview" role="status">{retentionPreview.text}</p>
        </div>
      </section>

      <section className="project-settings__section" aria-labelledby="rescan-title">
        <div className="project-settings__section-head">
          <div><h3 id="rescan-title">Automatic rescanning</h3><p>Keep findings current when new vulnerability intelligence is published.</p></div>
        </div>
        <div className="rescan-control">
          <label htmlFor="rescan-interval">Rescan project in the background</label>
          <select id="rescan-interval" value={rescanIntervalHours} disabled={saving} onChange={event => setRescanIntervalHours(event.target.value)}>
            {RESCAN_OPTIONS.map(([value, label]) => <option value={value} key={label}>{label}</option>)}
          </select>
          <p className="rescan-note" role="note">(!) Only the default branch is rescanned. The last uploaded SBOM is reused; no new upload is required.</p>
        </div>
      </section>

      <section className="project-settings__section" aria-labelledby="team-access-title">
        <div className="project-settings__section-head">
          <div><h3 id="team-access-title">Team access</h3><p>Project grants can only narrow a team’s global capabilities. Blocked permissions cannot be granted here.</p></div>
        </div>

        {teams.length > 3 && <div className="project-access-tools">
          <label><span>Find team</span><input type="search" value={teamFilter} onChange={event => setTeamFilter(event.target.value)} placeholder="Team name" /></label>
          <label><span>Role for filtered teams</span><select value={bulkRole} onChange={event => setBulkRole(event.target.value)}><option value="">Choose role…</option>{Object.keys(ROLES).map(role => <option key={role}>{role}</option>)}</select></label>
          <button className="btn btn-outline" disabled={!bulkRole || saving} onClick={applyBulkRole}>Apply</button>
        </div>}

        {visibleTeams.length === 0 ? <div className="project-settings__empty"><strong>No teams found</strong><span>Change the filter or create a team in Access management.</span></div> :
        <div className="project-access-wrap"><table className="project-access-table">
          <thead><tr><th scope="col">Team</th><th scope="col">Project role</th><th scope="col">Effective permissions</th></tr></thead>
          <tbody>{visibleTeams.map(team => {
            const grant = grantByTeam.get(team.id)
            const values = grant?.permissions || []
            const role = grant ? roleFor(values) : 'None'
            const ceiling = ceilingFor(team)
            const expanded = expandedTeams.has(team.id) || role === 'Custom'
            const effective = values.filter(permission => ceiling.includes(permission))
            const blocked = values.filter(permission => !ceiling.includes(permission))
            return <tr key={team.id}>
              <th scope="row"><span className="project-access-team__name">{team.name}</span><span className="project-access-team__meta">{plural(team.memberCount || 0, 'member')} · {plural(team.keyCount || 0, 'API key')}</span>{team.builtin && <span className="project-access-badge">Built-in</span>}</th>
              <td><label className="sr-only" htmlFor={`role-${team.id}`}>{team.name} project role</label><select id={`role-${team.id}`} value={role} disabled={team.builtin || saving} onChange={event => setRole(team, event.target.value)}>
                <option>None</option>{Object.keys(ROLES).map(name => <option key={name} disabled={!roleSupported(team, name)}>{name}</option>)}{role === 'Custom' && <option>Custom</option>}
              </select></td>
              <td>
                {team.builtin ? <div className="permission-summary"><strong>Full access</strong><span>Built-in administrators bypass project ACL.</span></div> : <>
                  <div className="permission-summary"><strong>{effective.length ? effective.map(permission => PERMISSION_META[permission]?.label || permission).join(', ') : 'No project access'}</strong><span>{effective.length} of {permissions.length} effective{blocked.length ? ` · ${blocked.length} blocked by global ceiling` : ''}</span></div>
                  <button className="project-access-customize" type="button" aria-expanded={expanded} aria-controls={`permissions-${team.id}`} onClick={() => setExpandedTeams(current => { const next = new Set(current); next.has(team.id) ? next.delete(team.id) : next.add(team.id); return next })}>{expanded ? 'Hide custom permissions' : 'Customize permissions'}</button>
                  {expanded && <fieldset id={`permissions-${team.id}`} className="project-permission-grid" disabled={saving}><legend>Custom permissions for {team.name}</legend>{permissions.map(permission => {
                    const meta = PERMISSION_META[permission] || { label: permission, desc: permission, global: '' }
                    const isBlocked = !ceiling.includes(permission)
                    return <label key={permission} className={isBlocked ? 'is-blocked' : ''}><input type="checkbox" checked={values.includes(permission)} disabled={isBlocked || saving} onChange={() => togglePermission(team, permission)} /><span><strong>{meta.label}</strong><small>{isBlocked ? `Blocked · requires ${meta.global}` : meta.desc}</small></span></label>
                  })}</fieldset>}
                </>}
              </td>
            </tr>
          })}</tbody>
        </table></div>}
      </section>

      <section className="project-settings__section project-settings__danger" aria-labelledby="branches-title">
        <div className="project-settings__section-head"><div><h3 id="branches-title">Branch deletion</h3><p>Deleting a branch permanently removes its SBOM snapshots and stored findings. This action cannot be undone.</p></div></div>
        {!enrichedBranches?.length ? <div className="project-settings__empty"><strong>No branches</strong><span>Branches appear after the first upload.</span></div> : <div className="branch-policy-list">
          {enrichedBranches.map(branch => {
            const isCurrent = branch.name === selectedBranch
            const canDelete = branch.canDelete ?? !branch.isDefault
            return <article className="branch-policy-row" key={branch.uuid || branch.name}>
              <div className="branch-policy-main"><div className="branch-policy-name"><strong>{branch.name}</strong>{branch.isDefault && <span>Default</span>}{isCurrent && <span>Current</span>}{branch.eligibleForCleanup && <span className="is-warning">Cleanup due</span>}</div>
                <dl><div><dt>Last activity</dt><dd>{formatDate(activity(branch))}</dd></div><div><dt>Last scan</dt><dd>{formatDate(branch.lastScanAt)}</dd></div><div><dt>Stored history</dt><dd>{plural(branch.bomCount || 0, 'SBOM snapshot')} · {plural(branch.findingCount || 0, 'finding')}</dd></div>{branch.cleanupEligibleAt && <div><dt>Cleanup eligible</dt><dd>{formatDate(branch.cleanupEligibleAt)}</dd></div>}</dl>
              </div>
              <div className="branch-policy-action">{!canDelete && <span>{branch.deleteBlockedReason || 'This branch is protected'}</span>}<button className="btn btn-danger" disabled={!canDelete || deletingBranch === branch.name} onClick={() => beginDelete(branch)}>{deletingBranch === branch.name ? 'Deleting…' : isCurrent ? 'Delete current branch' : 'Delete branch'}</button></div>
            </article>
          })}
        </div>}
      </section>

      <dialog ref={dialogRef} className="branch-delete-dialog" onCancel={event => { event.preventDefault(); closeDelete() }} onClose={closeDelete} aria-labelledby="delete-branch-title">
        {confirmBranch && <form method="dialog" onSubmit={event => { event.preventDefault(); removeBranch() }}>
          <div className="branch-delete-dialog__head"><h3 id="delete-branch-title">Delete branch {confirmBranch.name}?</h3><button type="button" onClick={closeDelete} aria-label="Close deletion dialog">×</button></div>
          <p>This permanently deletes {plural(confirmBranch.bomCount || 0, 'SBOM snapshot')} and {plural(confirmBranch.findingCount || 0, 'finding')} stored for this branch.{confirmBranch.name === selectedBranch ? ' You will return to the default branch.' : ''}</p>
          <label htmlFor="confirm-branch-name">Type <strong>{confirmBranch.name}</strong> to confirm</label>
          <input ref={confirmInputRef} id="confirm-branch-name" value={confirmName} onChange={event => setConfirmName(event.target.value)} autoComplete="off" />
          <div className="branch-delete-dialog__actions"><button type="button" className="btn btn-outline" onClick={closeDelete}>Cancel</button><button type="submit" className="btn btn-danger" disabled={confirmName !== confirmBranch.name || Boolean(deletingBranch)}>{deletingBranch ? 'Deleting…' : 'Delete branch and history'}</button></div>
        </form>}
      </dialog>
    </div>
  )
}
