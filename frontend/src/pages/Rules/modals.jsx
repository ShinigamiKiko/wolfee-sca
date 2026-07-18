import { useRef, useState } from 'react'
import { COND_KEYS, COND_OPS, EMPTY_COND, condLabel, condType, uid } from './constants'
import { IcoBtn, Toggle } from './common'

export function RuleModal({ open, initial, onClose, onSave }) {
  const isEdit = !!initial
  const [name, setName] = useState('')
  const [desc, setDesc] = useState('')
  const [action, setAction] = useState('block')
  const [conds, setConds] = useState([{ ...EMPTY_COND }])
  const [nameErr, setNameErr] = useState(false)
  const mounted = useRef(false)

  if (open && !mounted.current) {
    mounted.current = true
    const src = initial
    Promise.resolve().then(() => {
      setName(src?.name || '')
      setDesc(src?.desc || '')
      setAction(src?.action || 'block')
      setConds(src?.conds?.length ? src.conds.map(c => ({ key: c.key, op: c.op, val: c.val })) : [{ ...EMPTY_COND }])
      setNameErr(false)
    })
  }
  if (!open) mounted.current = false

  const handleClose = () => {
    setName(''); setDesc(''); setAction('block'); setConds([{ ...EMPTY_COND }]); setNameErr(false)
    onClose()
  }

  const handleSave = () => {
    if (!name.trim()) { setNameErr(true); return }
    const builtConds = conds.filter(c => c.val.trim()).map(c => ({ key: c.key, op: c.op, val: c.val, type: condType(c.key, c.val), label: condLabel(c.key, c.op, c.val) }))
    onSave({ id: initial?.id || ('rule-' + uid()), priority: initial?.priority || 99, name: name.trim(), desc: desc.trim(), conds: builtConds, action, enabled: initial?.enabled ?? true })
    handleClose()
  }

  const setCond = (i, f, v) => setConds(p => p.map((c, idx) => idx === i ? { ...c, [f]: v } : c))
  const addCond = () => setConds(p => [...p, { ...EMPTY_COND }])
  const removeCond = (i) => setConds(p => p.filter((_, idx) => idx !== i))
  const acCls = (a) => action !== a ? 'rules__action-card' : `rules__action-card rules__action-card--${a}-on`

  if (!open) return null

  return (
    <div className="rules__modal-overlay" onClick={e => { if (e.target === e.currentTarget) handleClose() }}>
      <div className="rules__modal">
        <div className="rules__modal-head">
          <div className="rules__modal-title">{isEdit ? 'Редактировать правило' : 'Новое правило'}</div>
          <button className="rules__close-btn" onClick={handleClose}>✕</button>
        </div>
        <div className="rules__modal-body">
          <div className="rules__form-row">
            <label className="rules__form-label">Название</label>
            <input className="rules__form-input" value={name} onChange={e => { setName(e.target.value); setNameErr(false) }} placeholder="напр. Critical KEV Block" style={nameErr ? { borderColor: 'var(--crit)' } : {}} />
          </div>
          <div className="rules__form-row">
            <label className="rules__form-label">Описание</label>
            <textarea className="rules__form-textarea" value={desc} onChange={e => setDesc(e.target.value)} placeholder="Когда применяется это правило..." />
          </div>
          <div className="rules__cond-group">
            <div className="rules__cond-group-title">Условия <span>(все должны совпасть — AND)</span></div>
            {conds.map((c, i) => (
              <div className="rules__cond-row" key={i}>
                <select className="rules__form-select rules__cond-key" value={c.key} onChange={e => setCond(i, 'key', e.target.value)}>{COND_KEYS.map(k => <option key={k}>{k}</option>)}</select>
                <select className="rules__form-select rules__cond-op" value={c.op} onChange={e => setCond(i, 'op', e.target.value)}>{COND_OPS.map(o => <option key={o}>{o}</option>)}</select>
                <input className="rules__form-input rules__cond-val" value={c.val} onChange={e => setCond(i, 'val', e.target.value)} placeholder="значение" />
                {conds.length > 1 && <IcoBtn danger title="Убрать" onClick={() => removeCond(i)}>✕</IcoBtn>}
              </div>
            ))}
            <button className="btn btn-outline" style={{ height: 28, fontSize: 11, marginTop: 6 }} onClick={addCond}>+ Добавить условие</button>
          </div>
          <div className="rules__form-row">
            <label className="rules__form-label">Действие</label>
            <div className="rules__action-cards">
              {[{ key: 'block', ico: '🚫', name: 'Block', desc: 'Разрывает CI/CD pipeline' }, { key: 'warn', ico: '⚠', name: 'Warn', desc: 'Предупреждение, не блокирует' }, { key: 'ignore', ico: '○', name: 'Ignore', desc: 'Только логирует' }].map(({ key, ico, name: n, desc: d }) => (
                <div key={key} className={acCls(key)} onClick={() => setAction(key)}><div className="rules__action-card-ico" style={key === 'block' ? { color: 'var(--crit)' } : key === 'warn' ? { color: 'var(--med)' } : {}}>{ico}</div><div className="rules__action-card-name">{n}</div><div className="rules__action-card-desc">{d}</div></div>
              ))}
            </div>
          </div>
        </div>
        <div className="rules__modal-foot">
          <button className="btn btn-outline" onClick={handleClose}>Отмена</button>
          <button className="btn btn-accent" onClick={handleSave}>{isEdit ? 'Сохранить' : 'Создать правило'}</button>
        </div>
      </div>
    </div>
  )
}

export function IgnoreModal({ open, onClose, onSave, projects }) {
  const [idVal, setIdVal] = useState('')
  const [action, setAction] = useState('ignore')
  const [reason, setReason] = useState('')
  const [scope, setScope] = useState('все проекты')
  const [expires, setExpires] = useState('')
  const [noExp, setNoExp] = useState(false)
  const [idErr, setIdErr] = useState(false)
  const projectOptions = ['все проекты', ...(projects || []).map(p => p.name)]

  const reset = () => { setIdVal(''); setAction('ignore'); setReason(''); setScope('все проекты'); setExpires(''); setNoExp(false); setIdErr(false) }
  const handleClose = () => { reset(); onClose() }

  const handleSave = () => {
    if (!idVal.trim()) { setIdErr(true); return }
    const upper = idVal.trim().toUpperCase()
    const isCve = upper.startsWith('CVE-')
    const isGhsa = upper.startsWith('GHSA-')
    const displayId = (isCve || isGhsa) ? upper : idVal.trim()
    const sub = isGhsa ? 'GitHub Security Advisory' : isCve ? '' : 'пакет · все версии'
    onSave({ id: displayId, sub, note: reason.trim() || 'Причина не указана', action, scope, expires: noExp ? null : expires || null })
    reset(); onClose()
  }

  const acCls = (a) => action === a ? `rules__action-card rules__action-card--${a}-on` : 'rules__action-card'
  if (!open) return null

  return (
    <div className="rules__modal-overlay" onClick={e => { if (e.target === e.currentTarget) handleClose() }}>
      <div className="rules__modal">
        <div className="rules__modal-head"><div className="rules__modal-title">Добавить исключение по CVE / GHSA</div><button className="rules__close-btn" onClick={handleClose}>✕</button></div>
        <div className="rules__modal-body">
          <div className="rules__form-row"><label className="rules__form-label">Идентификатор</label><input className="rules__form-input" value={idVal} onChange={e => { setIdVal(e.target.value); setIdErr(false) }} placeholder="CVE-2024-XXXXX  ·  GHSA-xxxx-xxxx-xxxx  ·  package-name" style={idErr ? { borderColor: 'var(--crit)' } : {}} /></div>
          <div className="rules__form-row"><label className="rules__form-label">Действие при совпадении</label><div className="rules__action-cards">{[{ key: 'ignore', ico: '○', name: 'Ignore', desc: 'Полностью скрыть из результатов' }, { key: 'warn', ico: '⚠', name: 'Warn', desc: 'Предупреждение, не блокировать' }, { key: 'block', ico: '🚫', name: 'Block', desc: 'Блокировать CI/CD pipeline' }].map(({ key, ico, name, desc }) => <div key={key} className={acCls(key)} onClick={() => setAction(key)}><div className="rules__action-card-ico" style={key === 'warn' ? { color: 'var(--med)' } : key === 'block' ? { color: 'var(--crit)' } : {}}>{ico}</div><div className="rules__action-card-name">{name}</div><div className="rules__action-card-desc">{desc}</div></div>)}</div></div>
          <div className="rules__form-row"><label className="rules__form-label">Причина (обязательно)</label><textarea className="rules__form-textarea" value={reason} onChange={e => setReason(e.target.value)} placeholder="Mitigation на уровне инфраструктуры, недостижимость кода, dev-only зависимость..." /></div>
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: 12 }}>
            <div className="rules__form-row" style={{ marginBottom: 0 }}><label className="rules__form-label">Проект</label><select className="rules__form-select" value={scope} onChange={e => setScope(e.target.value)}>{projectOptions.map(p => <option key={p} value={p}>{p}</option>)}</select></div>
            <div className="rules__form-row" style={{ marginBottom: 0 }}><label className="rules__form-label">Срок истечения</label><input className="rules__form-input" type="date" value={expires} onChange={e => setExpires(e.target.value)} disabled={noExp} /></div>
            <div className="rules__form-row" style={{ marginBottom: 0 }}><label className="rules__form-label">Без срока</label><div style={{ display: 'flex', alignItems: 'center', height: 34, gap: 8 }}><Toggle on={noExp} onChange={setNoExp} /><span style={{ fontSize: 12, color: 'var(--sub)' }}>Бессрочно</span></div></div>
          </div>
        </div>
        <div className="rules__modal-foot"><button className="btn btn-outline" onClick={handleClose}>Отмена</button><button className="btn btn-accent" onClick={handleSave}>Добавить</button></div>
      </div>
    </div>
  )
}
