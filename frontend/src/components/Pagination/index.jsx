
export function paginate(items, page, pageSize) {
  const total = Array.isArray(items) ? items.length : 0
  const pageCount = Math.max(1, Math.ceil(total / pageSize))
  const safePage = Math.min(Math.max(1, page | 0), pageCount)
  const start = (safePage - 1) * pageSize
  return {
    pageItems: (items || []).slice(start, start + pageSize),
    pageCount,
    page: safePage,
    total,
  }
}

export default function Pagination({ page, pageCount, onChange, total, pageSize }) {
  if (!pageCount || pageCount <= 1) return null

  const go = (n) => {
    const clamped = Math.min(Math.max(1, n), pageCount)
    if (clamped !== page) onChange(clamped)
  }

  const numbers = []
  const window = 2
  const addGap = () => numbers.push('…')
  const addN = (n) => numbers.push(n)
  for (let i = 1; i <= pageCount; i++) {
    if (i === 1 || i === pageCount || Math.abs(i - page) <= window) {
      addN(i)
    } else if (numbers[numbers.length - 1] !== '…') {
      addGap()
    }
  }

  const pageInfo = (typeof total === 'number' && pageSize)
    ? `${(page - 1) * pageSize + 1}–${Math.min(page * pageSize, total)} of ${total}`
    : null

  return (
    <div
      className="pagination"
      style={{
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'center',
        gap: 6,
        padding: '14px 8px 20px',
        flexWrap: 'wrap',
      }}
    >
      {pageInfo && (
        <span style={{ fontSize: 11, color: 'var(--dim)', marginRight: 10 }}>{pageInfo}</span>
      )}
      <button
        className="btn btn-outline"
        style={{ padding: '4px 10px', fontSize: 12 }}
        disabled={page <= 1}
        onClick={() => go(page - 1)}
      >‹ Prev</button>

      {numbers.map((n, i) => (
        n === '…'
          ? <span key={`g${i}`} style={{ fontSize: 12, color: 'var(--dim)', padding: '0 4px' }}>…</span>
          : <button
              key={n}
              onClick={() => go(n)}
              className={n === page ? 'btn btn-accent' : 'btn btn-outline'}
              style={{ padding: '4px 10px', fontSize: 12, minWidth: 32 }}
              aria-current={n === page ? 'page' : undefined}
            >{n}</button>
      ))}

      <button
        className="btn btn-outline"
        style={{ padding: '4px 10px', fontSize: 12 }}
        disabled={page >= pageCount}
        onClick={() => go(page + 1)}
      >Next ›</button>
    </div>
  )
}
