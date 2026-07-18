import { ActionPill, IcoBtn, Toggle } from './common'

export function PoliciesTab({ rules, onToggle, onDelete, onEdit }) {
  const pCls = (n) => ({ 1: 'rules__priority--1', 2: 'rules__priority--2', 3: 'rules__priority--3' })[Math.min(n, 3)] || ''
  return (
    <div className="rules__section">
      <div className="rules__section-head"><div className="rules__section-title">Правила политики<span>приоритет ↑ = выполняется первым · совпавшее правило останавливает цепочку</span></div></div>
      <table className="rules__table">
        <thead><tr><th style={{ width: 36 }}>#</th><th style={{ width: 260 }}>Правило</th><th>Условия</th><th style={{ width: 110 }}>Действие</th><th style={{ width: 70 }}>Статус</th><th style={{ width: 72 }}></th></tr></thead>
        <tbody>
          {rules.map(r => (
            <tr key={r.id}>
              <td><div className={`rules__priority ${pCls(r.priority)}`}>{r.priority}</div></td>
              <td><div className="rules__rule-name">{r.name}</div><div className="rules__rule-desc">{r.desc}</div><div className="rules__rule-id">{r.id}</div></td>
              <td><div className="rules__conds">{r.conds.map((c, i) => <span key={i} className={`rules__ctag rules__ctag--${c.type}`}>{c.label}</span>)}</div></td>
              <td><ActionPill action={r.action} /></td>
              <td><Toggle on={r.enabled} onChange={v => onToggle(r.id, v)} /></td>
              <td><div className="rules__row-actions"><IcoBtn title="Редактировать" onClick={() => onEdit(r)}>✎</IcoBtn><IcoBtn danger title="Удалить" onClick={() => onDelete(r.id)}>✕</IcoBtn></div></td>
            </tr>
          ))}
          {rules.length === 0 && <tr><td colSpan={6} style={{ textAlign: 'center', padding: '32px 18px', color: 'var(--dim)', fontSize: 12 }}>Нет правил — нажмите «+ Новое правило» чтобы создать</td></tr>}
        </tbody>
      </table>
    </div>
  )
}

function NumThreshItem({ label, col, val, set, max, hint }) {
  const handleInput = (raw) => {
    const n = parseInt(raw, 10)
    if (raw === '' || raw === '-') { set(0); return }
    if (!isNaN(n) && n >= 0) set(Math.min(n, max))
  }
  return (
    <div className="rules__thresh-item">
      <div className="rules__thresh-label"><span style={{ color: col }}>●</span> {label}</div>
      <div className="rules__thresh-control" style={{ gap: 8 }}>
        <input type="number" min={0} max={max} value={val} onChange={e => handleInput(e.target.value)} style={{ width: 58, height: 32, border: '1px solid var(--border2)', borderRadius: 7, fontFamily: 'var(--mono)', fontSize: 16, fontWeight: 700, color: col, textAlign: 'center', background: 'var(--white)', outline: 'none', padding: 0 }} onFocus={e => e.target.style.borderColor = 'var(--accent)'} onBlur={e => e.target.style.borderColor = 'var(--border2)'} />
        <input type="range" min={0} max={max} value={val} className="rules__thresh-input" onChange={e => set(Number(e.target.value))} />
      </div>
      <div className="rules__thresh-hint">{hint}</div>
    </div>
  )
}

function ToggleThreshItem({ label, col, on, onChange, hint }) {
  return (
    <div className="rules__thresh-item">
      <div className="rules__thresh-label"><span style={{ color: col }}>●</span> {label}</div>
      <div className="rules__thresh-control" style={{ gap: 12, marginTop: 6 }}><Toggle on={on} onChange={onChange} /><span style={{ fontSize: 12, color: 'var(--sub)' }}>{on ? 'Блокировать при наличии' : 'Не блокировать'}</span></div>
      <div className="rules__thresh-hint" style={{ marginTop: 10 }}>{hint}</div>
    </div>
  )
}

export function ThresholdsTab({ values, onChange, onSave }) {
  const { crit, high, med, epss, kev, toxic, malware, poc } = values
  return (
    <div className="rules__section">
      <div className="rules__section-head"><div className="rules__section-title">CI/CD Gate — Пороги<span>при превышении пайплайн возвращает exit code 1</span></div><button className="btn btn-accent" style={{ height: 28, fontSize: 12 }} onClick={onSave}>Сохранить</button></div>
      <div className="rules__thresh-grid">
        <NumThreshItem label="Critical" col="var(--crit)" val={crit} set={v => onChange({ ...values, crit: v })} max={1000} hint="Максимум допустимых критических уязвимостей. 0 = любая блокирует." />
        <NumThreshItem label="High" col="var(--high)" val={high} set={v => onChange({ ...values, high: v })} max={1000} hint="Высоких уязвимостей не более N перед блокировкой." />
        <NumThreshItem label="Medium" col="var(--med)" val={med} set={v => onChange({ ...values, med: v })} max={1000} hint="Средних уязвимостей. Чаще всего не используют как gate." />
        <ToggleThreshItem label="KEV присутствие" col="var(--safe)" on={kev} onChange={v => onChange({ ...values, kev: v })} hint="Активно эксплуатируемые — немедленный fail независимо от количества." />
        <ToggleThreshItem label="Toxic пакеты" col="var(--crit)" on={toxic} onChange={v => onChange({ ...values, toxic: v })} hint="Вредоносные / тайпосквоттинг пакеты." />
        <ToggleThreshItem label="Malware (OSV/OSSF)" col="var(--crit)" on={malware} onChange={v => onChange({ ...values, malware: v })} hint="Подтверждённые вредоносные пакеты из OSV.dev MAL-* и ossf/malicious-packages." />
        <ToggleThreshItem label="Public PoC" col="var(--high)" on={poc} onChange={v => onChange({ ...values, poc: v })} hint="Уязвимость с публично доступным proof-of-concept эксплойтом." />
        <div className="rules__thresh-item">
          <div className="rules__thresh-label"><span style={{ color: 'var(--high)' }}>●</span> EPSS-порог</div>
          <div className="rules__thresh-control" style={{ gap: 8 }}>
            <input type="number" min={0} max={1} step={0.1} value={(epss / 10).toFixed(1)} onChange={e => { const v = parseFloat(e.target.value); if (!isNaN(v) && v >= 0 && v <= 1) onChange({ ...values, epss: Math.round(v * 10) }) }} style={{ width: 58, height: 32, border: '1px solid var(--border2)', borderRadius: 7, fontFamily: 'var(--mono)', fontSize: 16, fontWeight: 700, color: 'var(--high)', textAlign: 'center', background: 'var(--white)', outline: 'none', padding: 0 }} onFocus={e => e.target.style.borderColor = 'var(--accent)'} onBlur={e => e.target.style.borderColor = 'var(--border2)'} />
            <input type="range" min={0} max={10} value={epss} className="rules__thresh-input" onChange={e => onChange({ ...values, epss: Number(e.target.value) })} />
          </div>
          <div className="rules__thresh-hint">Блокировать если EPSS уязвимости выше этого значения.</div>
        </div>
      </div>
      <div className="rules__ci-preview"><span style={{ color: '#4a7fff' }}>#</span>{' Wolfee SCA Gate — пример вывода при провале\n'}<span style={{ color: 'var(--crit)' }}>✗</span>{' '}<span style={{ color: '#fff' }}>CVE-2024-3094</span>{' · xz-utils 5.6.0 · CRITICAL + KEV → '}<span style={{ color: 'var(--crit)' }}>BLOCKED</span>{'\n'}<span style={{ color: 'var(--crit)' }}>✗</span>{' '}<span style={{ color: '#fff' }}>CVE-2023-44487</span>{' · nghttp2 1.57.0 · PUBLIC PoC → '}<span style={{ color: 'var(--crit)' }}>BLOCKED</span>{'\n'}<span style={{ color: 'var(--high)' }}>⚠</span>{' '}<span style={{ color: '#fff' }}>CVE-2024-1234</span>{' · lodash 4.17.20 · HIGH · EPSS 0.61 → '}<span style={{ color: 'var(--high)' }}>WARN</span>{'\n'}<span style={{ color: 'var(--crit)' }}>EXIT 1</span><span style={{ color: 'var(--sub)' }}>{' · threshold: CRITICAL=0, PoC=block'}</span></div>
    </div>
  )
}

export function IgnoreListTab({ ignores, onDelete }) {
  return (
    <div className="rules__section">
      <div className="rules__section-head"><div className="rules__section-title">Список исключений<span>CVE / GHSA / пакеты игнорируются при сканировании · указывайте причину и срок</span></div></div>
      {ignores.length === 0 ? (
        <div style={{ textAlign: 'center', padding: '40px 20px', color: 'var(--dim)', fontSize: 12 }}>Нет исключений — нажмите «+ Ignore CVE» чтобы добавить</div>
      ) : (
        <>
          <div className="rules__ignore-head"><div className="rules__ih">Идентификатор</div><div className="rules__ih">Причина</div><div className="rules__ih">Действие</div><div className="rules__ih">Область</div><div className="rules__ih">Истекает</div><div /></div>
          {ignores.map(ig => (
            <div className="rules__ignore-row" key={ig.id + ig.scope}>
              <div><div className="rules__ignore-id">{ig.id}</div>{ig.sub && <div className="rules__ignore-sub">{ig.sub}</div>}</div>
              <div className="rules__ignore-note">{ig.note}</div>
              <div><ActionPill action={ig.action} /></div>
              <div><span className="rules__scope-tag">{ig.scope}</span></div>
              <div className="rules__ignore-exp">{ig.expires || 'без срока'}{ig.expired && <span className="rules__expired"> ● истёк</span>}</div>
              <div className="rules__row-actions" style={{ opacity: 1 }}><IcoBtn danger title="Удалить" onClick={() => onDelete(ig.id)}>✕</IcoBtn></div>
            </div>
          ))}
        </>
      )}
    </div>
  )
}
