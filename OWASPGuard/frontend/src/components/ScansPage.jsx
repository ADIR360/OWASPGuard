import { useState, useEffect } from 'react'
import { useAuth } from './AuthContext'
import { getApiBase } from '../api'

/* ── SVG Icons ── */
const SearchIcon = () => (
  <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
    <circle cx="11" cy="11" r="8" /><line x1="21" y1="21" x2="16.65" y2="16.65" />
  </svg>
)
const CheckIcon = () => (
  <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
    <polyline points="20 6 9 17 4 12" />
  </svg>
)
const XIcon = () => (
  <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
    <line x1="18" y1="6" x2="6" y2="18" /><line x1="6" y1="6" x2="18" y2="18" />
  </svg>
)
const ClockIcon = () => (
  <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
    <circle cx="12" cy="12" r="10" /><polyline points="12 6 12 12 16 14" />
  </svg>
)
const ClipboardIcon = () => (
  <svg width="40" height="40" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round">
    <path d="M16 4h2a2 2 0 012 2v14a2 2 0 01-2 2H6a2 2 0 01-2-2V6a2 2 0 012-2h2" />
    <rect x="8" y="2" width="8" height="4" rx="1" ry="1" />
  </svg>
)

export function ScansPage() {
  const { token } = useAuth()
  const [scans, setScans] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(null)
  const [search, setSearch] = useState('')

  useEffect(() => {
    if (token) fetchScans()
  }, [token])

  const fetchScans = async () => {
    setLoading(true)
    setError(null)
    try {
      const res = await fetch(`${getApiBase()}/scans?limit=100`, {
        headers: { Authorization: `Bearer ${token}` },
      })
      if (!res.ok) throw new Error(`Error ${res.status}`)
      const data = await res.json()
      setScans(Array.isArray(data) ? data : data.scans || [])
    } catch (err) {
      setError(err.message)
    } finally {
      setLoading(false)
    }
  }

  const filteredScans = scans.filter(s => {
    if (!search.trim()) return true
    const q = search.toLowerCase()
    return (
      (s.repo || '').toLowerCase().includes(q) ||
      String(s.id).includes(q) ||
      (s.status || '').toLowerCase().includes(q)
    )
  })

  const formatDuration = (s) => {
    if (!s.started_at || !s.finished_at) return '\u2014'
    const start = new Date(s.started_at)
    const end = new Date(s.finished_at)
    const diffMs = end - start
    if (diffMs < 0) return '\u2014'
    const mins = Math.floor(diffMs / 60000)
    const secs = Math.floor((diffMs % 60000) / 1000)
    return mins > 0 ? `${mins}m ${secs}s` : `${secs}s`
  }

  const formatDate = (iso) => {
    if (!iso) return '\u2014'
    const d = new Date(iso)
    const now = new Date()
    const diffMs = now - d
    const hours = Math.floor(diffMs / 3600000)
    const days = Math.floor(diffMs / 86400000)
    if (hours < 1) return 'Just now'
    if (hours < 24) return `${hours}h ago`
    if (days < 7) return `${days}d ago`
    return d.toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' })
  }

  const getStatusBadge = (status) => {
    const s = (status || '').toLowerCase()
    if (s === 'done' || s === 'success' || s === 'completed') return { cls: 'status-success', label: 'Completed', Icon: CheckIcon }
    if (s === 'running' || s === 'in_progress') return { cls: 'status-running', label: 'Running', Icon: ClockIcon }
    if (s === 'failed' || s === 'error') return { cls: 'status-failed', label: 'Failed', Icon: XIcon }
    return { cls: 'status-default', label: status || 'Unknown', Icon: () => <span style={{display:'inline-block',width:6,height:6,borderRadius:'50%',background:'#718096'}} /> }
  }

  return (
    <div className="scans-page">
      <div className="scans-header">
        <div>
          <h1 className="scans-title">Scan History</h1>
          <p style={{ margin: '4px 0 0', color: '#718096', fontSize: '0.9rem' }}>
            {scans.length} scan{scans.length !== 1 ? 's' : ''} recorded
          </p>
        </div>
        <div className="scans-header-actions">
          <div className="scans-search-wrap">
            <span className="scans-search-icon"><SearchIcon /></span>
            <input
              type="text"
              className="scans-search"
              placeholder="Search scans..."
              value={search}
              onChange={e => setSearch(e.target.value)}
            />
          </div>
          <button className="scans-new-btn" onClick={() => window.location.href = '/repos'}>
            + New Scan
          </button>
        </div>
      </div>

      {error && <div className="error-banner">{error}</div>}

      {loading ? (
        <div className="scans-loading"><div className="spinner" /><p>Loading scans...</p></div>
      ) : filteredScans.length === 0 ? (
        <div className="scans-empty">
          <span className="scans-empty-icon"><ClipboardIcon /></span>
          <h3>No scans found</h3>
          <p>{search ? 'Try a different search query' : 'Run your first scan from Repositories'}</p>
        </div>
      ) : (
        <div className="scans-table-wrap">
          <table className="scans-table">
            <thead>
              <tr>
                <th>Scan ID</th>
                <th>Repository</th>
                <th>Status</th>
                <th>Duration</th>
                <th>Critical</th>
                <th>High</th>
                <th>Medium</th>
                <th>Low</th>
                <th>Total</th>
                <th>Date</th>
              </tr>
            </thead>
            <tbody>
              {filteredScans.map(s => {
                const st = getStatusBadge(s.status)
                const sev = s.severity || {}
                const total = s.total_vulnerabilities || (
                  (sev.CRITICAL || 0) + (sev.HIGH || 0) + (sev.MEDIUM || 0) + (sev.LOW || 0) + (sev.INFO || 0)
                )
                return (
                  <tr key={s.id} className="scans-row">
                    <td className="scan-id">S-{s.id}</td>
                    <td className="scan-repo" title={s.repo || s.source || ''}>
                      {s.repo || s.source || '\u2014'}
                    </td>
                    <td>
                      <span className={`scan-status-badge ${st.cls}`}>
                        <span className="scan-status-icon"><st.Icon /></span> {st.label}
                      </span>
                    </td>
                    <td className="scan-duration">{formatDuration(s)}</td>
                    <td><span className="sev-badge sev-critical">{sev.CRITICAL || 0}</span></td>
                    <td><span className="sev-badge sev-high">{sev.HIGH || 0}</span></td>
                    <td><span className="sev-badge sev-medium">{sev.MEDIUM || 0}</span></td>
                    <td><span className="sev-badge sev-low">{sev.LOW || 0}</span></td>
                    <td>
                      <span className="scan-findings-count">{total}</span>
                    </td>
                    <td className="scan-date">{formatDate(s.started_at || s.finished_at)}</td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}
