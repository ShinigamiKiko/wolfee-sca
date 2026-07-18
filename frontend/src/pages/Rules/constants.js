export const COND_KEYS = ['severity', 'cvss3', 'epss', 'kev', 'poc', 'toxic', 'malware', 'deprecated', 'vulns', 'package', 'cve']
export const COND_OPS = ['=', '>=', '<=', '>', '<', '!=']

const COND_TYPE_MAP = {
  severity: (val) => val === 'CRITICAL' ? 'sev' : val === 'HIGH' ? 'high-sev' : 'low-sev',
  cvss3: () => 'epss',
  epss: () => 'epss',
  kev: () => 'kev',
  poc: () => 'poc',
  toxic: () => 'toxic',
  malware: () => 'toxic',
  deprecated: () => 'pkg',
  vulns: () => 'low-sev',
  package: () => 'pkg',
  cve: () => 'cve',
}

export function condType(key, val) { return COND_TYPE_MAP[key]?.(val) || 'pkg' }
export function condLabel(key, op, val) { return `${key} ${op} ${val}` }
export function uid() { return Date.now().toString(36) + Math.random().toString(36).slice(2, 6) }

export const EMPTY_COND = { key: 'severity', op: '=', val: '' }

export const SEED_POLICIES = [
  { id: 'rule-001', priority: 1, name: 'Critical + KEV', desc: 'Уязвимость критического уровня И активно эксплуатируется (CISA KEV).', conds: [{ key: 'severity', op: '=', val: 'CRITICAL', type: 'sev', label: 'severity = CRITICAL' }, { key: 'kev', op: '=', val: 'true', type: 'kev', label: 'KEV = true' }], action: 'block', enabled: true },
  { id: 'rule-002', priority: 2, name: 'Toxic пакет', desc: 'Пакет помечен как вредоносный, тайпосквот или backdoor.', conds: [{ key: 'toxic', op: '=', val: 'true', type: 'toxic', label: 'toxic = true' }], action: 'block', enabled: true },
  { id: 'rule-003', priority: 3, name: 'Critical + PoC публичный', desc: 'Критическая уязвимость с публично доступным proof-of-concept эксплойтом.', conds: [{ key: 'severity', op: '=', val: 'CRITICAL', type: 'sev', label: 'severity = CRITICAL' }, { key: 'poc', op: '=', val: 'true', type: 'poc', label: 'PoC = true' }], action: 'block', enabled: true },
  { id: 'rule-004', priority: 4, name: 'High EPSS > 0.5', desc: 'Высокая уязвимость с вероятностью эксплуатации более 50% по EPSS.', conds: [{ key: 'severity', op: '=', val: 'HIGH', type: 'high-sev', label: 'severity = HIGH' }, { key: 'epss', op: '>=', val: '0.50', type: 'epss', label: 'epss >= 0.50' }], action: 'warn', enabled: true },
  { id: 'rule-005', priority: 5, name: 'CVSS >= 9.0', desc: 'Числовой CVSS-балл 9.0 и выше независимо от текстовой метки серьёзности.', conds: [{ key: 'cvss3', op: '>=', val: '9.0', type: 'epss', label: 'cvss3 >= 9.0' }], action: 'warn', enabled: true },
  { id: 'rule-006', priority: 6, name: 'Устаревший пакет + vuln', desc: 'Пакет помечен deprecated в deps.dev и содержит хотя бы одну уязвимость.', conds: [{ key: 'deprecated', op: '=', val: 'true', type: 'pkg', label: 'deprecated = true' }, { key: 'vulns', op: '>', val: '0', type: 'low-sev', label: 'vulns > 0' }], action: 'ignore', enabled: false },
]

export const SEED_IGNORES = [
  { id: 'CVE-2023-44487', sub: 'HTTP/2 Rapid Reset', note: 'Mitigated at load balancer level — nginx patched in infra', action: 'ignore', scope: 'все проекты', expires: '2025-06-30' },
  { id: 'CVE-2024-21626', sub: 'runc breakout', note: 'Не используем runc напрямую, только containerd', action: 'warn', scope: 'все проекты', expires: '2025-03-01', expired: true },
  { id: 'lodash', sub: 'npm · все версии', note: 'Используется только в build-time, не попадает в runtime бандл', action: 'ignore', scope: 'все проекты', expires: null },
  { id: 'CVE-2022-25881', sub: 'http-cache-semantics', note: 'Dev dependency — недостижим в production, проверено reachability', action: 'block', scope: 'все проекты', expires: '2025-09-01' },
  { id: 'CVE-2023-26115', sub: 'word-wrap', note: 'Только в Storybook, отдельный dev-сервер, не в production', action: 'warn', scope: 'все проекты', expires: null },
  { id: 'GHSA-c2qf-rxjj-qqgw', sub: 'GitHub Security Advisory', note: 'semver ReDoS — входные данные только из trusted CI окружения', action: 'warn', scope: 'все проекты', expires: '2025-12-01' },
]

export const DEFAULT_THRESHOLDS = {
  crit: 0,
  high: 3,
  med: 10,
  epss: 7,
  kev: true,
  toxic: true,
  malware: true,
  poc: true,
}
