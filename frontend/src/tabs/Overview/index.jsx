import { useEffect, useMemo, useState } from 'react'
import { fetchTriage } from '../../lib/api'
import TrendChart from './TrendChart'

const SEV_BARS = [
  { label: 'Critical', color: '#d04060', bg: 'rgba(208,64,96,.06)', key: 'C' },
  { label: 'High',     color: '#c87030', bg: 'rgba(200,112,48,.06)', key: 'H' },
  { label: 'Medium',   color: '#a88020', bg: 'rgba(168,128,32,.06)', key: 'M' },
  { label: 'Low',      color: '#2a6aaa', bg: 'rgba(42,106,170,.06)', key: 'L' },
  { label: 'Unknown',  color: '#8aa0bc', bg: 'transparent',           key: 'U' },
]

function MiniCard({ label, num, color, sub, rows }) {
  return (
    <div className="mini-chart-card">
      <div className="mini-chart-card__label">{label}</div>
      <div className="mini-chart-card__num" style={{ color }}>{num}</div>
      <div className="mini-chart-card__sub">{sub}</div>
      {rows && (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 7 }}>
          {rows.map(r => {
            const pct = r.max > 0 ? Math.round(r.val / r.max * 100) : 0
            return (
              <div key={r.label}>
                <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 4 }}>
                  <span style={{ fontSize: 10, fontWeight: 600, color: 'var(--sub)' }}>{r.label}</span>
                  <span style={{ fontFamily: 'var(--mono)', fontSize: 11, fontWeight: 700, color: r.color }}>{r.val}</span>
                </div>
                <div style={{ height: 6, background: 'var(--border)', borderRadius: 3, overflow: 'hidden' }}>
                  <div style={{ height: '100%', width: `${pct}%`, background: r.color, borderRadius: 3, transition: 'width 1s cubic-bezier(.34,1.56,.64,1)' }} />
                </div>
              </div>
            )
          })}
        </div>
      )}
    </div>
  )
}

export default function Overview({ project: p, active }) {
  const s = p.s || {}
  const totalCves = p.t || 0
  const pkgs = p.pkgs || 0
  const scanResults = p.scanResults || []

  const [triageCount, setTriageCount] = useState(0)
  useEffect(() => {
    const uuid = p._uuid || p.id
    if (!uuid) return
    let cancelled = false
    fetchTriage(uuid).then(entries => {
      if (!cancelled) setTriageCount((entries || []).length)
    }).catch(() => {})
    return () => { cancelled = true }
  }, [p._uuid, p.id])

  const realMetrics = useMemo(() => {
    let vulnerable = 0, clean = 0, unknown = 0
    let direct = 0, transitive = 0
    let withFix = 0, noFix = 0
    let kev = 0, pocs = 0, exploitableOrPoc = 0

    for (const pkg of scanResults) {
      const hasVulns = (pkg.vulns || []).length > 0 || (pkg.vulnCount || 0) > 0
      if (hasVulns) vulnerable++
      else if (pkg.rel) clean++
      else unknown++

      if (pkg.rel === 'direct') direct++
      else if (pkg.rel === 'transitive') transitive++

      let pkgHasExploit = false
      for (const v of (pkg.vulns || [])) {
        if (!v) continue
        if (v.fixAvailable || v.fix) withFix++
        else noFix++
        if (v.inKev) { kev++; pkgHasExploit = true }
        if (v.pocs?.length > 0) { pocs++; pkgHasExploit = true }
      }
      if (pkgHasExploit) exploitableOrPoc++
    }

    return { vulnerable, clean, unknown, direct, transitive, withFix, noFix, kev, pocs, exploitableOrPoc }
  }, [scanResults])

  const licenseStats = useMemo(() => {
    const components = p.components || []
    const classify = (lic) => {
      if (!lic) return 'unknown'
      const l = lic.toString().toUpperCase()
      if (/AGPL|SSPL|EUPL|OSL|CDDL|\bGPL\b/.test(l)) return 'copyleft'
      if (/LGPL|MPL|EPL/.test(l))                    return 'weak'
      if (/MIT|APACHE|BSD|ISC|WTFPL|UNLICENSE|CC0|ZLIB|PYTHON/.test(l)) return 'permissive'
      return 'unknown'
    }
    const unique = new Set()
    const bucket = { permissive: 0, weak: 0, copyleft: 0, unknown: 0 }
    for (const c of components) {
      let lic = null
      if (c.licenses?.length) {
        const l = c.licenses[0]
        lic = l?.license?.id || l?.license?.name || l?.expression || null
      }
      if (lic) unique.add(lic)
      bucket[classify(lic)]++
    }
    const total = Math.max(components.length, 1)
    const topColor = bucket.copyleft > 0 ? '#d04060'
                   : bucket.unknown > total * 0.2 ? '#a88020'
                   : '#1a8a5a'
    return {
      uniqueCount: unique.size,
      topColor,
      rows: [
        { label: 'Permissive',    val: bucket.permissive, max: total, color: '#1a8a5a' },
        { label: 'Weak copyleft', val: bucket.weak,       max: total, color: '#a88020' },
        { label: 'Copyleft',      val: bucket.copyleft,   max: total, color: '#d04060' },
        { label: 'Unknown',       val: bucket.unknown,    max: total, color: '#8aa0bc' },
      ].filter(r => r.val > 0 || r.label !== 'Unknown'),
    }
  }, [p.components])

  const maxBar = Math.max(...SEV_BARS.map(b => s[b.key] || 0), 1)

  const untriaged = Math.max(0, totalCves - triageCount)

  return (
    <>
      <div style={{ background: 'var(--white)', border: '1px solid var(--border)', borderRadius: 12, overflow: 'hidden', marginBottom: 16 }}>
        <div style={{ padding: '16px 20px 0', fontSize: 11, fontWeight: 700, color: 'var(--dim)', textTransform: 'uppercase', letterSpacing: '.08em' }}>Vulnerability trend</div>
        <div style={{ padding: '14px 20px 0' }}><TrendChart project={p} active={active} /></div>
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(5,1fr)', borderTop: '1px solid var(--border)', marginTop: 14 }}>
          {SEV_BARS.map((b, i) => {
            const cnt = s[b.key] || 0
            const pct = Math.round(cnt / maxBar * 100)
            return (
              <div key={b.label} style={{ padding: '14px 16px', background: b.bg, borderRight: i < 4 ? '1px solid var(--border)' : 'none', display: 'flex', flexDirection: 'column', gap: 8 }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 7 }}>
                  <div style={{ width: 9, height: 9, borderRadius: 2, background: b.color }} />
                  <span style={{ fontSize: 11, fontWeight: 700, color: cnt > 0 ? b.color : 'var(--dim)' }}>{b.label}</span>
                </div>
                <div style={{ fontFamily: 'var(--mono)', fontSize: 32, fontWeight: 700, lineHeight: 1, color: cnt > 0 ? b.color : 'var(--dim)' }}>{cnt}</div>
                <div style={{ width: '100%', height: 5, background: 'var(--border)', borderRadius: 3, overflow: 'hidden' }}>
                  <div style={{ height: '100%', width: `${pct}%`, background: b.color, borderRadius: 3, transition: 'width 1s cubic-bezier(.34,1.56,.64,1)' }} />
                </div>
                <div style={{ fontSize: 10, color: 'var(--sub)', fontFamily: 'var(--mono)' }}>{cnt === 1 ? '1 vuln' : `${cnt} vulns`}</div>
              </div>
            )
          })}
        </div>
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: 14, marginBottom: 14 }}>
        <MiniCard
          label="Components"
          color="#2a6aaa"
          num={pkgs}
          sub={`${pkgs} librar${pkgs === 1 ? 'y' : 'ies'}`}
          rows={[
            { label: 'Total',      val: pkgs,                                                       max: pkgs || 1,           color: '#2a6aaa' },
            { label: 'Vulnerable', val: realMetrics.vulnerable,                                     max: pkgs || 1,           color: '#d04060' },
            { label: 'Clean',      val: Math.max(pkgs - realMetrics.vulnerable - realMetrics.unknown, 0), max: pkgs || 1,     color: '#1a8a5a' },
            { label: 'Unknown',    val: realMetrics.unknown,                                        max: pkgs || 1,           color: '#8aa0bc' },
          ]}
        />
        <MiniCard
          label="Triage progress"
          color="#1a8a5a"
          num={triageCount}
          sub={`${triageCount} of ${totalCves} CVEs`}
          rows={[
            { label: 'Triaged',   val: triageCount, max: Math.max(totalCves, 1), color: '#1a8a5a' },
            { label: 'Untriaged', val: untriaged,   max: Math.max(totalCves, 1), color: '#c87030' },
          ]}
        />
        <MiniCard
          label="Threat intelligence"
          color="#d04060"
          num={realMetrics.kev + realMetrics.pocs}
          sub="exploitable or has PoC"
          rows={[
            { label: 'CISA KEV',     val: realMetrics.kev,  max: Math.max(realMetrics.kev + realMetrics.pocs, 1), color: '#d04060' },
            { label: 'PoC on GitHub', val: realMetrics.pocs, max: Math.max(realMetrics.kev + realMetrics.pocs, 1), color: '#c87030' },
          ]}
        />
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: 14 }}>
        <MiniCard
          label="Dependency types"
          color="#2a6aaa"
          num={pkgs}
          sub={`${pkgs} total`}
          rows={[
            { label: 'Direct',     val: realMetrics.direct,     max: Math.max(pkgs, 1), color: '#2a6aaa' },
            { label: 'Transitive', val: realMetrics.transitive, max: Math.max(pkgs, 1), color: '#8aa0bc' },
          ]}
        />
        <MiniCard
          label="Fix available"
          color="#1a8a5a"
          num={realMetrics.withFix}
          sub={`${realMetrics.withFix} of ${totalCves} CVEs`}
          rows={[
            { label: 'With fix',   val: realMetrics.withFix, max: Math.max(totalCves, 1), color: '#1a8a5a' },
            { label: 'No fix yet', val: realMetrics.noFix,   max: Math.max(totalCves, 1), color: '#c8d4e8' },
          ]}
        />
        <MiniCard
          label="Licenses"
          color={licenseStats.topColor}
          num={licenseStats.uniqueCount}
          sub={licenseStats.uniqueCount === 1 ? '1 unique license' : `${licenseStats.uniqueCount} unique licenses`}
          rows={licenseStats.rows}
        />
      </div>
    </>
  )
}
