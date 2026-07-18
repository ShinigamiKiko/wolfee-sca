import { useCallback, useEffect, useRef, useState } from 'react'
import './_rules.scss'
import { fetchRulesConfig, saveRulesConfig } from '../../lib/api'
import { DEFAULT_THRESHOLDS, SEED_IGNORES, SEED_POLICIES } from './constants'
import { PageHeader, Toast } from './common'
import { IgnoreModal, RuleModal } from './modals'
import { IgnoreListTab, PoliciesTab, ThresholdsTab } from './tabs'

export default function RulesPage({ projects = [] }) {
  const [tab, setTab] = useState(0)
  const [rules, setRules] = useState(SEED_POLICIES)
  const [ignores, setIgnores] = useState(SEED_IGNORES)
  const [thresholds, setThresholds] = useState(DEFAULT_THRESHOLDS)
  const [ruleModal, setRuleModal] = useState(false)
  const [editRule, setEditRule] = useState(null)
  const [ignModal, setIgnModal] = useState(false)
  const [toast, setToast] = useState(null)
  const [toastGone, setToastGone] = useState(false)
  const [loading, setLoading] = useState(true)
  const timerRef = useRef(null)

  const showToast = useCallback((msg) => {
    setToastGone(false)
    setToast(msg)
    clearTimeout(timerRef.current)
    timerRef.current = setTimeout(() => {
      setToastGone(true)
      setTimeout(() => setToast(null), 300)
    }, 2500)
  }, [])

  const persistConfig = useCallback(async (nextRules, nextIgnores, nextThresholds, okMessage) => {
    try {
      await saveRulesConfig({ policies: nextRules, ignores: nextIgnores, thresholds: nextThresholds })
      if (okMessage) showToast(okMessage)
    } catch (e) {
      showToast(`✕ Ошибка сохранения: ${e.message}`)
    }
  }, [showToast])

  useEffect(() => {
    const ac = new AbortController()
    ;(async () => {
      try {
        const cfg = await fetchRulesConfig(ac.signal)
        const loadedPolicies = Array.isArray(cfg?.policies) ? cfg.policies : []
        const loadedIgnores  = Array.isArray(cfg?.ignores)  ? cfg.ignores  : []
        const loadedThresh   = cfg?.thresholds ? { ...DEFAULT_THRESHOLDS, ...cfg.thresholds } : DEFAULT_THRESHOLDS

        const needsSeed = loadedPolicies.length === 0 && loadedIgnores.length === 0
        const finalPolicies  = needsSeed ? SEED_POLICIES : loadedPolicies
        const finalIgnores   = needsSeed ? SEED_IGNORES  : loadedIgnores
        const finalThresh    = loadedThresh

        setRules(finalPolicies)
        setIgnores(finalIgnores)
        setThresholds(finalThresh)

        if (needsSeed) {
          saveRulesConfig({ policies: finalPolicies, ignores: finalIgnores, thresholds: finalThresh }).catch(() => {})
        }
      } catch {
        setRules(SEED_POLICIES)
        setIgnores(SEED_IGNORES)
        setThresholds(DEFAULT_THRESHOLDS)
      } finally {
        setLoading(false)
      }
    })()
    return () => ac.abort()
  }, [])

  const openNewRule = () => { setEditRule(null); setRuleModal(true) }
  const openEditRule = (r) => { setEditRule(r); setRuleModal(true) }
  const closeRuleModal = () => { setRuleModal(false); setEditRule(null) }

  const handleSaveRule = (r) => {
    const next = editRule
      ? rules.map(x => x.id === r.id ? r : x)
      : [...rules, { ...r, priority: rules.length + 1 }]
    setRules(next)
    persistConfig(next, ignores, thresholds, editRule ? '✓ Правило обновлено' : '✓ Правило создано')
  }

  const handleToggleRule = (id, v) => {
    const next = rules.map(r => r.id === id ? { ...r, enabled: v } : r)
    setRules(next)
    persistConfig(next, ignores, thresholds, '✓ Статус правила обновлён')
  }

  const handleDeleteRule = (id) => {
    const next = rules.filter(r => r.id !== id)
    setRules(next)
    persistConfig(next, ignores, thresholds, '✓ Правило удалено')
  }

  const handleDeleteIgnore = (id) => {
    const next = ignores.filter(ig => ig.id !== id)
    setIgnores(next)
    persistConfig(rules, next, thresholds, '✓ Исключение удалено')
  }

  const handleSaveIgnore = (entry) => {
    const next = [...ignores, entry]
    setIgnores(next)
    persistConfig(rules, next, thresholds, `✓ Добавлено — ${entry.id}`)
  }

  const activeCount = rules.filter(r => r.enabled).length
  const blockCount = rules.filter(r => r.action === 'block' && r.enabled).length
  const warnCount = rules.filter(r => r.action === 'warn' && r.enabled).length

  const tabs = [
    { label: 'Политики' },
    { label: 'Пороги CI/CD' },
    { label: 'Исключения', badge: ignores.length },
  ]

  return (
    <>
      {loading && <div style={{ marginBottom: 12, fontSize: 12, color: 'var(--sub)' }}>Загрузка правил с backend…</div>}
      <PageHeader onNewRule={openNewRule} onIgnoreCve={() => setIgnModal(true)} />

      <div className="rules__stats">
        <div className="rules__scard rules__scard--active"><div className="rules__scard-num" style={{ color: 'var(--safe)' }}>{activeCount}</div><div className="rules__scard-lbl">Активных правил</div><div className="rules__scard-meta">применяются ко всем проектам</div></div>
        <div className="rules__scard rules__scard--block"><div className="rules__scard-num" style={{ color: 'var(--crit)' }}>{blockCount}</div><div className="rules__scard-lbl">Блокирующих</div><div className="rules__scard-meta">разрывают CI/CD pipeline</div></div>
        <div className="rules__scard rules__scard--warn"><div className="rules__scard-num" style={{ color: 'var(--med)' }}>{warnCount}</div><div className="rules__scard-lbl">Предупреждений</div><div className="rules__scard-meta">не блокируют, оповещают</div></div>
        <div className="rules__scard rules__scard--ignore"><div className="rules__scard-num" style={{ color: 'var(--sub)' }}>{ignores.length}</div><div className="rules__scard-lbl">Исключений</div><div className="rules__scard-meta">CVE и пакеты в whitelist</div></div>
      </div>

      <div className="rules__tabs">
        {tabs.map((t, i) => (
          <button key={i} className={`rules__tab${tab === i ? ' rules__tab--on' : ''}`} onClick={() => setTab(i)}>
            {t.label}
            {t.badge != null && <span className="rules__tab-badge">{t.badge}</span>}
          </button>
        ))}
      </div>

      {tab === 0 && <PoliciesTab rules={rules} onToggle={handleToggleRule} onDelete={handleDeleteRule} onEdit={openEditRule} />}
      {tab === 1 && <ThresholdsTab values={thresholds} onChange={setThresholds} onSave={() => persistConfig(rules, ignores, thresholds, '✓ Пороги сохранены')} />}
      {tab === 2 && <IgnoreListTab ignores={ignores} onDelete={handleDeleteIgnore} />}

      <RuleModal open={ruleModal} initial={editRule} onClose={closeRuleModal} onSave={handleSaveRule} />
      <IgnoreModal open={ignModal} projects={projects} onClose={() => setIgnModal(false)} onSave={handleSaveIgnore} />
      <Toast msg={toast} gone={toastGone} />
    </>
  )
}
