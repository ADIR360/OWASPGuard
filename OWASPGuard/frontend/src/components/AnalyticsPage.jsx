import { useState, useEffect } from 'react'
import { useAuth } from './AuthContext'
import { getApiBase } from '../api'
import {
  PieChart, Pie, Cell, Tooltip, ResponsiveContainer,
  AreaChart, Area, CartesianGrid, XAxis, YAxis,
  BarChart, Bar,
} from 'recharts'

const SEVERITY_COLORS = {
  CRITICAL: '#E53E3E',
  HIGH: '#DD6B20',
  MEDIUM: '#D69E2E',
  LOW: '#38A169',
  INFO: '#718096',
}

const STATUS_COLORS = {
  OPEN: '#E53E3E',
  FIXED: '#48bb78',
  IGNORED: '#718096',
}

/* ── SVG Icons for Insights ── */
const AlertCircle = ({ color }) => (
  <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke={color} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
    <circle cx="12" cy="12" r="10" /><line x1="12" y1="8" x2="12" y2="12" /><line x1="12" y1="16" x2="12.01" y2="16" />
  </svg>
)
const CheckCircle = ({ color }) => (
  <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke={color} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
    <path d="M22 11.08V12a10 10 0 11-5.93-9.14" /><polyline points="22 4 12 14.01 9 11.01" />
  </svg>
)
const InfoIcon = ({ color }) => (
  <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke={color} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
    <circle cx="12" cy="12" r="10" /><line x1="12" y1="16" x2="12" y2="12" /><line x1="12" y1="8" x2="12.01" y2="8" />
  </svg>
)
const TrophyIcon = ({ color }) => (
  <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke={color} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
    <path d="M6 9H4.5a2.5 2.5 0 010-5H6" /><path d="M18 9h1.5a2.5 2.5 0 000-5H18" />
    <path d="M4 22h16" /><path d="M10 22V8a2 2 0 00-2-2H6v7a5 5 0 005 5" />
    <path d="M14 22V8a2 2 0 012-2h2v7a5 5 0 01-5 5" />
  </svg>
)

export function AnalyticsPage() {
  const { token } = useAuth()
  const [analytics, setAnalytics] = useState(null)
  const [stats, setStats] = useState(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(null)

  useEffect(() => {
    fetchData()
  }, [token])

  const fetchData = async () => {
    setLoading(true)
    setError(null)
    try {
      const [analyticsRes, statsRes] = await Promise.all([
        fetch(`${getApiBase()}/analytics`, { headers: { Authorization: `Bearer ${token}` } }),
        fetch(`${getApiBase()}/stats`, { headers: { Authorization: `Bearer ${token}` } }),
      ])
      if (!analyticsRes.ok || !statsRes.ok) throw new Error('Failed to fetch analytics data')
      const [analyticsData, statsData] = await Promise.all([analyticsRes.json(), statsRes.json()])
      setAnalytics(analyticsData)
      setStats(statsData)
    } catch (err) {
      setError(err.message)
    } finally {
      setLoading(false)
    }
  }

  if (loading) {
    return (
      <div className="analytics-page">
        <div className="analytics-page-loading"><div className="spinner" /><p>Loading analytics...</p></div>
      </div>
    )
  }

  if (error) {
    return (
      <div className="analytics-page">
        <div className="error-banner">{error}</div>
      </div>
    )
  }

  const sevData = analytics?.severity_distribution
    ? Object.entries(analytics.severity_distribution)
        .map(([name, value]) => ({ name, value }))
        .filter(d => d.value > 0)
    : []

  const statusData = analytics?.status_distribution
    ? Object.entries(analytics.status_distribution).map(([name, value]) => ({ name, value }))
    : []

  const timelineData = (analytics?.vulnerabilities_over_time || []).map((d, i) => ({
    label: d.date ? new Date(d.date).toLocaleDateString('en-US', { month: 'short', day: 'numeric' }) : `#${i + 1}`,
    total: d.total || 0,
    source: d.source || d.repo || '',
  }))

  const totalFindings = stats?.total_findings || 0
  const openFindings = stats?.open_findings || 0
  const fixedFindings = stats?.fixed_findings || 0
  const highSev = stats?.high_severity || 0

  // Build insights with SVG icons
  const insights = []
  const sevDist = analytics?.severity_distribution || {}
  if (sevDist.CRITICAL > 0) insights.push({ type: 'critical', text: `${sevDist.CRITICAL} critical vulnerabilities require immediate attention`, IconComp: AlertCircle, color: '#E53E3E' })
  if (sevDist.HIGH > 0) insights.push({ type: 'warning', text: `${sevDist.HIGH} high-severity findings need to be addressed soon`, IconComp: AlertCircle, color: '#DD6B20' })
  if (fixedFindings > 0) insights.push({ type: 'success', text: `${fixedFindings} vulnerabilities have been resolved`, IconComp: CheckCircle, color: '#48bb78' })
  if (openFindings === 0 && totalFindings > 0) insights.push({ type: 'success', text: 'All vulnerabilities have been addressed!', IconComp: TrophyIcon, color: '#48bb78' })
  if (totalFindings === 0) insights.push({ type: 'info', text: 'No scan data yet. Run a scan to see analytics.', IconComp: InfoIcon, color: '#718096' })

  return (
    <div className="analytics-page">
      <div className="analytics-page-header">
        <h1 className="analytics-page-title">Analytics</h1>
        <p className="analytics-page-subtitle">Comprehensive security insights and trends</p>
      </div>

      {/* Summary Stats */}
      <div className="analytics-stats-row">
        <div className="analytics-stat-card">
          <span className="analytics-stat-label">Total Findings</span>
          <span className="analytics-stat-value" style={{ color: 'var(--accent)' }}>{totalFindings}</span>
        </div>
        <div className="analytics-stat-card">
          <span className="analytics-stat-label">Open</span>
          <span className="analytics-stat-value" style={{ color: '#E53E3E' }}>{openFindings}</span>
        </div>
        <div className="analytics-stat-card">
          <span className="analytics-stat-label">Fixed</span>
          <span className="analytics-stat-value" style={{ color: '#48bb78' }}>{fixedFindings}</span>
        </div>
        <div className="analytics-stat-card">
          <span className="analytics-stat-label">Critical + High</span>
          <span className="analytics-stat-value" style={{ color: '#DD6B20' }}>{highSev}</span>
        </div>
      </div>

      {/* Charts Grid */}
      <div className="analytics-charts-grid">
        {/* Severity Distribution */}
        <div className="analytics-chart-card">
          <h3 className="analytics-chart-title">Severity Distribution</h3>
          {sevData.length > 0 ? (
            <>
              <ResponsiveContainer width="100%" height={260}>
                <PieChart>
                  <Pie data={sevData} dataKey="value" nameKey="name" innerRadius={55} outerRadius={90} paddingAngle={3}>
                    {sevData.map(e => <Cell key={e.name} fill={SEVERITY_COLORS[e.name] || '#4A5568'} />)}
                  </Pie>
                  <Tooltip contentStyle={{ background: '#1a222d', border: '1px solid #2d3748', borderRadius: 8, color: '#f7fafc' }} />
                </PieChart>
              </ResponsiveContainer>
              <div className="analytics-legend">
                {sevData.map(d => (
                  <span key={d.name} className="legend-item">
                    <span className="legend-dot" style={{ background: SEVERITY_COLORS[d.name] }} />
                    {d.name}: {d.value}
                  </span>
                ))}
              </div>
            </>
          ) : (
            <div className="analytics-chart-empty">No severity data</div>
          )}
        </div>

        {/* Status Distribution */}
        <div className="analytics-chart-card">
          <h3 className="analytics-chart-title">Vulnerability Status</h3>
          {statusData.some(d => d.value > 0) ? (
            <>
              <ResponsiveContainer width="100%" height={260}>
                <BarChart data={statusData} barSize={40}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#2d3748" />
                  <XAxis dataKey="name" tick={{ fontSize: 12, fill: '#a0aec0' }} />
                  <YAxis tick={{ fontSize: 12, fill: '#a0aec0' }} />
                  <Tooltip contentStyle={{ background: '#1a222d', border: '1px solid #2d3748', borderRadius: 8, color: '#f7fafc' }} />
                  <Bar dataKey="value" radius={[6, 6, 0, 0]}>
                    {statusData.map(e => <Cell key={e.name} fill={STATUS_COLORS[e.name] || '#4A5568'} />)}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </>
          ) : (
            <div className="analytics-chart-empty">No status data</div>
          )}
        </div>

        {/* Vulnerabilities Over Time */}
        <div className="analytics-chart-card wide">
          <h3 className="analytics-chart-title">Vulnerabilities Over Time</h3>
          {timelineData.length > 0 ? (
            <ResponsiveContainer width="100%" height={280}>
              <AreaChart data={timelineData}>
                <defs>
                  <linearGradient id="colorTotal" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#3182ce" stopOpacity={0.3} />
                    <stop offset="95%" stopColor="#3182ce" stopOpacity={0} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="#2d3748" />
                <XAxis dataKey="label" tick={{ fontSize: 11, fill: '#a0aec0' }} />
                <YAxis tick={{ fontSize: 11, fill: '#a0aec0' }} />
                <Tooltip contentStyle={{ background: '#1a222d', border: '1px solid #2d3748', borderRadius: 8, color: '#f7fafc' }} />
                <Area type="monotone" dataKey="total" stroke="#3182ce" strokeWidth={2} fill="url(#colorTotal)" dot={{ r: 4, fill: '#3182ce', stroke: '#1a222d', strokeWidth: 2 }} />
              </AreaChart>
            </ResponsiveContainer>
          ) : (
            <div className="analytics-chart-empty">Run scans to see trend data</div>
          )}
        </div>
      </div>

      {/* Actionable Insights */}
      {insights.length > 0 && (
        <div className="analytics-insights">
          <h3 className="analytics-insights-title">Actionable Insights</h3>
          <div className="analytics-insights-list">
            {insights.map((ins, i) => (
              <div key={i} className={`analytics-insight-item insight-${ins.type}`}>
                <span className="insight-icon"><ins.IconComp color={ins.color} /></span>
                <span className="insight-text">{ins.text}</span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  )
}
