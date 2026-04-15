const counts = (findings) => {
  const c = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 }
  for (const f of findings) {
    const s = (f.severity || 'INFO').toUpperCase()
    if (c[s] !== undefined) c[s]++
    else if (s === 'MODERATE') c.MEDIUM = (c.MEDIUM || 0) + 1  // normalise MODERATE→MEDIUM
  }
  return c
}

export function SummaryCards({ findings, severitySummary }) {
  // Prefer server-side counts (accurate over full dataset) when available,
  // fall back to counting from the locally loaded findings array.
  const c = severitySummary
    ? {
        CRITICAL: severitySummary.CRITICAL || 0,
        HIGH: severitySummary.HIGH || 0,
        MEDIUM: (severitySummary.MEDIUM || 0) + (severitySummary.MODERATE || 0),
        LOW: severitySummary.LOW || 0,
        INFO: severitySummary.INFO || 0,
      }
    : counts(findings)

  const total = severitySummary
    ? Object.values(c).reduce((a, b) => a + b, 0)
    : findings.length

  const cards = [
    { label: 'Total',    value: total,      color: '#3182ce', className: 'card-total'    },
    { label: 'Critical', value: c.CRITICAL, color: '#e53e3e', className: 'card-critical' },
    { label: 'High',     value: c.HIGH,     color: '#dd6b20', className: 'card-high'     },
    { label: 'Medium',   value: c.MEDIUM,   color: '#d69e2e', className: 'card-medium'   },
    { label: 'Low',      value: c.LOW,      color: '#38a169', className: 'card-low'      },
  ]

  return (
    <div className="summary-cards">
      {cards.map((card) => (
        <div
          key={card.label}
          className={`card ${card.className}`}
          style={{ borderLeft: `3px solid ${card.color}` }}
        >
          <span className="card-label">{card.label}</span>
          <span className="card-value">{card.value}</span>
        </div>
      ))}
    </div>
  )
}
