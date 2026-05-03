import {
  PieChart,
  Pie,
  Cell,
  Tooltip,
  ResponsiveContainer,
} from 'recharts'
import { ScanSourceForm } from './Sidebar'

const SEVERITY_COLORS = {
  CRITICAL: '#E53E3E',
  HIGH: '#DD6B20',
  MEDIUM: '#D69E2E',
  LOW: '#38A169',
  INFO: '#718096',
}

function buildSeverityData(findings, severitySummary) {
  // Prefer server-side summary (full dataset) over local array counting (capped at 500)
  if (severitySummary && Object.values(severitySummary).some(v => v > 0)) {
    return Object.entries({
      CRITICAL: severitySummary.CRITICAL || 0,
      HIGH: severitySummary.HIGH || 0,
      MEDIUM: (severitySummary.MEDIUM || 0) + (severitySummary.MODERATE || 0),
      LOW: severitySummary.LOW || 0,
      INFO: severitySummary.INFO || 0,
    }).map(([name, value]) => ({ name, value }))
  }
  // Fallback: count from local findings array
  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 }
  for (const f of findings) {
    const s = (f.severity || 'INFO').toUpperCase()
    if (counts[s] != null) counts[s]++
  }
  return Object.entries(counts).map(([name, value]) => ({ name, value }))
}

const RADIAN = Math.PI / 180
const renderCustomizedLabel = ({ cx, cy, midAngle, innerRadius, outerRadius, name, value }) => {
  if (value === 0) return null
  const radius = outerRadius + 22
  const x = cx + radius * Math.cos(-midAngle * RADIAN)
  const y = cy + radius * Math.sin(-midAngle * RADIAN)
  return (
    <text x={x} y={y} fill="#a0aec0" textAnchor={x > cx ? 'start' : 'end'} dominantBaseline="central" fontSize={12}>
      {`${name}: ${value}`}
    </text>
  )
}

export function AnalyticsPanel({ findings, severitySummary, onScan, loading }) {
  if (!findings.length && !onScan) return null

  const severityData = buildSeverityData(findings, severitySummary)
  const hasData = findings.length > 0 || (severitySummary && Object.values(severitySummary).some(v => v > 0))

  return (
    <section className="analytics-split">
      {/* Left: Chart */}
      <div className="analytics-chart-side">
        <div className="analytics-header">
          <h2>Analytics</h2>
          <span className="caption">Deeper insights from the current scan</span>
        </div>
        {hasData ? (
          <div className="analytics-donut-wrap">
            <ResponsiveContainer width="100%" height={280}>
              <PieChart>
                <Pie
                  data={severityData}
                  dataKey="value"
                  nameKey="name"
                  innerRadius={60}
                  outerRadius={95}
                  paddingAngle={3}
                  label={renderCustomizedLabel}
                >
                  {severityData.map((entry) => (
                    <Cell key={entry.name} fill={SEVERITY_COLORS[entry.name] || '#4A5568'} />
                  ))}
                </Pie>
                <Tooltip
                  contentStyle={{
                    background: '#1a222d',
                    border: '1px solid #2d3748',
                    borderRadius: 8,
                    color: '#f7fafc',
                  }}
                />
              </PieChart>
            </ResponsiveContainer>
            <div className="analytics-legend">
              {Object.entries(SEVERITY_COLORS).map(([name, color]) => (
                <span key={name} className="legend-item">
                  <span className="legend-dot" style={{ background: color }} />
                  {name}
                </span>
              ))}
            </div>
          </div>
        ) : (
          <div className="analytics-empty">
            <p>Run a scan to see analytics</p>
          </div>
        )}
      </div>

      {/* Right: Scan Source Form */}
      {onScan && (
        <div className="analytics-scan-side">
          <ScanSourceForm onScan={onScan} loading={loading} />
        </div>
      )}
    </section>
  )
}
