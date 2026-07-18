export function ActionPill({ action }) {
  const cfg = {
    block: ['rules__action-pill--block', '🚫 Block'],
    warn: ['rules__action-pill--warn', '⚠ Warn'],
    ignore: ['rules__action-pill--ignore', '○ Ignore'],
  }
  const [cls, label] = cfg[action] || cfg.ignore
  return <span className={`rules__action-pill ${cls}`}>{label}</span>
}

export function Toggle({ on, onChange }) {
  return (
    <button
      className={`rules__toggle rules__toggle--${on ? 'on' : 'off'}`}
      onClick={() => onChange(!on)}
      title={on ? 'Отключить' : 'Включить'}
    />
  )
}

export function IcoBtn({ onClick, danger, title, children }) {
  return (
    <button className={`rules__ico-btn${danger ? ' rules__ico-btn--del' : ''}`} onClick={onClick} title={title}>{children}</button>
  )
}

export function Toast({ msg, gone }) {
  if (!msg) return null
  return (
    <div className={`rules__toast${gone ? ' rules__toast--gone' : ''}`}>
      <span>✓</span><span>{msg}</span>
    </div>
  )
}

export function PageHeader({ onNewRule, onIgnoreCve }) {
  return (
    <div style={{ display: 'flex', alignItems: 'flex-start', justifyContent: 'space-between', marginBottom: 22 }}>
      <div>
        <div style={{ fontSize: 20, fontWeight: 800, letterSpacing: '-.4px' }}>Security Rules</div>
        <div style={{ fontSize: 12, color: 'var(--sub)', marginTop: 2 }}>
          Политики блокировки, пороги CI/CD и список исключений для всех проектов
        </div>
      </div>
      <div style={{ display: 'flex', gap: 8, flexShrink: 0 }}>
        <button className="btn btn-outline" onClick={onIgnoreCve}>+ Ignore CVE</button>
        <button className="btn btn-accent" onClick={onNewRule}>+ New Rule</button>
      </div>
    </div>
  )
}
