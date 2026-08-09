
import ActionButton from '../../components/ActionButton'

const AVATAR_COLORS = ['blue', 'green', 'orange', 'purple']

function initials(name) {
  if (!name) return '?'
  const parts = name.split(/[\s._@-]/).filter(Boolean)
  if (parts.length >= 2) return (parts[0][0] + parts[1][0]).toUpperCase()
  return name.slice(0, 2).toUpperCase()
}

function avatarColor(name) {
  if (!name) return 'blue'
  let h = 0
  for (let i = 0; i < name.length; i++) h = (h * 31 + name.charCodeAt(i)) | 0
  return AVATAR_COLORS[Math.abs(h) % AVATAR_COLORS.length]
}

export default function TriageTab({ entries, onRemove, canRemove = true, removing = false }) {
  if (!entries.length) return (
    <div className="triage-tab">
      <div className="triage-tab__empty">
        No triaged vulnerabilities yet.<br/>
        <span>Mark vulns as false positives or temporarily ignore them using ⋯ on any CVE row.</span>
      </div>
    </div>
  )

  return (
    <div className="triage-tab">
      <div className="triage-tab__header">
        <span>Vulnerability</span>
        <span>State</span>
        <span>Reason</span>
        <span>Expires</span>
        <span>By</span>
        <span></span>
      </div>

      {entries.map((e, i) => {
        const author = typeof e.author === 'string' ? e.author : (typeof e.by === 'string' ? e.by : '')
        const color  = avatarColor(author)
        const vulnId = typeof e.vulnId === 'string' ? e.vulnId : ''
        const pkg    = typeof e.pkg === 'string' ? e.pkg : ''
        const ver    = typeof e.ver === 'string' ? e.ver : ''
        const note   = typeof e.note === 'string' ? e.note : ''
        const expires = typeof e.expires === 'string' ? e.expires : ''
        return (
          <div className="triage-tab__row" key={vulnId + i} style={{animationDelay:`${i*30}ms`}}>

            <div>
              <div className="triage-tab__vuln-id">{vulnId}</div>
              <div className="triage-tab__pkg">
                {pkg}<span className="triage-tab__ver">@{ver}</span>
              </div>
            </div>

            <div>
              {e.action === 'fp'
                ? <span className="chip chip-fp" style={{fontSize:10,padding:'3px 8px'}}>False positive</span>
                : <span className="chip chip-ign" style={{fontSize:10,padding:'3px 8px'}}>Ignored</span>
              }
            </div>

            <div className="triage-tab__reason" title={note}>{note || '—'}</div>

            <div className="triage-tab__expires">{expires || '—'}</div>

            <div className="triage-tab__by">
              {author ? (
                <>
                  <span className={`avatar avatar--${color}`}>{initials(author)}</span>
                  <span className="triage-tab__by-name">{author}</span>
                </>
              ) : (
                <span className="triage-tab__by-name" style={{color:'var(--dim)'}}>—</span>
              )}
            </div>

            <ActionButton
              className="btn btn-outline"
              permission="VULNERABILITY_ANALYSIS"
              can={() => canRemove}
              loading={removing}
              style={{height:26,padding:'0 10px',fontSize:11}}
              onClick={() => onRemove({ vulnId: e.vulnId, pkg: e.pkg, ver: e.ver })}
            >
              Remove
            </ActionButton>

          </div>
        )
      })}
    </div>
  )
}
