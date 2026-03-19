import { useState, useEffect } from 'react'
import { useAuth } from './AuthContext'
import { getApiBase } from '../api'

export function ScansPage() {
  const { token } = useAuth()
  const [scans, setScans] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(null)
  const [search, setSearch] = useState('')

  useEffect(() => {
    fetchScans()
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
    if (!s.started_at || !s.finished_at) return '—'
    const start = new Date(s.started_at)
    const end = new Date(s.finished_at)
    const diffMs = end - start
    if (diffMs < 0) return '—'
    const mins = Math.floor(diffMs / 60000)
    const secs = Math.floor((diffMs % 60000) / 1000)
    return mins > 0 ? `${mins}m ${secs}s` : `${secs}s`
  }

  const formatDate = (iso) => {
    if (!iso) return '—'
    const d = new Date(iso)
    return d.toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' }) +
      ', ' + d.toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit' })
  }

  const getStatusBadge = (status) => {
    const s = (status || '').toLowerCase()
    if (s === 'done' || s === 'success' || s === 'completed') return { cls: 'status-success', label: 'Success', icon: '✅' }
    if (s === 'running' || s === 'in_progress') return { cls: 'status-running', label: 'Running', icon: '⏳' }
    if (s === 'failed' || s === 'error') return { cls: 'status-failed', label: 'Failed', icon: '❌' }
    return { cls: 'status-default', label: status || 'Unknown', icon: '•' }
  }

  return (
    <div className="scans-page">
      <div className="scans-header">
        <h1 className="scans-title">Scans History</h1>
        <div className="scans-header-actions">
          <div className="scans-search-wrap">
            <span className="scans-search-icon">🔍</span>
            <input
              type="text"
              className="scans-search"
              placeholder="Search scans..."
              value={search}
              onChange={e => setSearch(e.target.value)}
            />
          </div>
          <button className="scans-new-btn" onClick={() => window.location.href = '/'}>
            + New Scan
          </button>
        </div>
      </div>

      {error && <div className="error-banner">{error}</div>}

      {loading ? (
        <div className="scans-loading"><div className="spinner" /><p>Loading scans...</p></div>
      ) : filteredScans.length === 0 ? (
        <div className="scans-empty">
          <span className="scans-empty-icon">📋</span>
          <h3>No scans found</h3>
          <p>{search ? 'Try a different search query' : 'Run your first scan from the Dashboard'}</p>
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
                <th>Date/Time</th>
              </tr>
            </thead>
            <tbody>
              {filteredScans.map(s => {
                const st = getStatusBadge(s.status)
                const sev = s.severity || {}
                return (
                  <tr key={s.id} className="scans-row">
                    <td className="scan-id">S-{s.id}</td>
                    <td className="scan-repo">{s.repo || s.source || '—'}</td>
                    <td>
                      <span className={`scan-status-badge ${st.cls}`}>
                        <span className="scan-status-icon">{st.icon}</span> {st.label}
                      </span>
                    </td>
                    <td className="scan-duration">{formatDuration(s)}</td>
                    <td><span className="sev-badge sev-critical">{sev.CRITICAL || 0}</span></td>
                    <td><span className="sev-badge sev-high">{sev.HIGH || 0}</span></td>
                    <td><span className="sev-badge sev-medium">{sev.MEDIUM || 0}</span></td>
                    <td><span className="sev-badge sev-low">{sev.LOW || 0}</span></td>
                    <td>
                      <span className="scan-findings-count">
                        {s.total_vulnerabilities ?? s.total_vulns ?? 0}
                      </span>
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
