import { useState, useCallback, useEffect } from 'react'
import { Routes, Route, Navigate } from 'react-router-dom'
import './App.css'
import { Sidebar } from './components/Sidebar'
import { ViolationsPanel } from './components/ViolationsPanel'
import { SummaryCards } from './components/SummaryCards'
import { AnalyticsPanel } from './components/AnalyticsPanel'
import { LoginPage } from './components/LoginPage'
import { MemberManagement } from './components/MemberManagement'
import { SettingsPage } from './components/SettingsPage'
import { ScansPage } from './components/ScansPage'
import { RepositoriesPage } from './components/RepositoriesPage'
import { AnalyticsPage } from './components/AnalyticsPage'
import { useAuth } from './components/AuthContext'
import { runScan, getApiBase, downloadPdfReport } from './api'

/* Filter: exclude (1) FPs >60% AI confidence, (2) unverified low-ML findings, (3) FIXED/IGNORED statuses */
function filterFalsePositives(findings) {
  return findings.filter(f => {
    // Exclude FIXED and IGNORED — only show OPEN findings
    if (f.status === 'FIXED' || f.status === 'IGNORED') return false
    // Exclude AI-confirmed false positives
    if (f.ai_verdict === 'FALSE_POSITIVE' && f.ai_confidence != null && f.ai_confidence > 0.60) {
      return false
    }
    // Exclude unverified findings with low ML confidence
    if (!f.ai_verdict && f.ml_confidence != null && f.ml_confidence < 0.40) {
      return false
    }
    return true
  })
}

function Dashboard() {
  const { user, token } = useAuth()
  const [findings, setFindings] = useState([])
  const [severitySummary, setSeveritySummary] = useState(null)
  const [stats, setStats] = useState(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState(null)
  const [filters, setFilters] = useState({ severity: 'ALL', owasp: 'ALL', search: '' })
  const [apiConnected, setApiConnected] = useState(null)
  const [categorized, setCategorized] = useState({})
  const [exporting, setExporting] = useState(false)


  // Check API health
  useEffect(() => {
    fetch(`${getApiBase()}/health`)
      .then((r) => (r.ok ? setApiConnected(true) : setApiConnected(false)))
      .catch(() => setApiConnected(false))
  }, [])

  // Load existing findings from database on mount
  useEffect(() => {
    if (!token) return
    const headers = { Authorization: `Bearer ${token}` }
    const base = getApiBase()

    // Fetch all stored findings (limit 200 for fast initial load; full counts come from severity_summary)
    fetch(`${base}/dashboard/findings?limit=200`, { headers })
      .then((r) => (r.ok ? r.json() : Promise.reject()))
      .then((data) => {
        const raw = data.findings || []
        setFindings(filterFalsePositives(raw))
        if (data.severity_summary) setSeveritySummary(data.severity_summary)
      })
      .catch(() => {})

    // Fetch stats
    fetch(`${base}/stats`, { headers })
      .then((r) => (r.ok ? r.json() : Promise.reject()))
      .then((data) => {
        setStats(data)
        // stats also has by_severity — use it as fallback
        if (!severitySummary && data.by_severity) setSeveritySummary(data.by_severity)
      })
      .catch(() => {})
  }, [token])



  const refreshDashboard = useCallback(() => {
    if (!token) return
    const headers = { Authorization: `Bearer ${token}` }
    const base = getApiBase()
    fetch(`${base}/dashboard/findings?limit=200`, { headers })
      .then(r => r.ok ? r.json() : Promise.reject())
      .then(data => {
        setFindings(filterFalsePositives(data.findings || []))
        if (data.severity_summary) setSeveritySummary(data.severity_summary)
      })
      .catch(() => {})
    fetch(`${base}/stats`, { headers })
      .then(r => r.ok ? r.json() : Promise.reject())
      .then(data => {
        setStats(data)
        if (data.by_severity) setSeveritySummary(data.by_severity)
      })
      .catch(() => {})
  }, [token])

  const handleScan = useCallback(async (options) => {
    setLoading(true)
    setError(null)
    try {
      await runScan(undefined, options, token)
      // Re-fetch ALL findings from DB (not just this scan's results)
      refreshDashboard()
    } catch (err) {
      setError(err.message || 'Scan failed')
    } finally {
      setLoading(false)
    }
  }, [token, refreshDashboard])

  const handleExportPdf = useCallback(async () => {
    if (!findings.length) return
    setExporting(true)
    try {
      await downloadPdfReport({ findings, stats: stats || {}, categorized: categorized || {} })
    } catch (err) {
      setError(err.message || 'Failed to export PDF report')
    } finally {
      setExporting(false)
    }
  }, [findings, stats, categorized])

  const filteredFindings = findings.filter((f) => {
    const sev = (f.severity || '').toUpperCase()
    const owasp = (f.owasp_category || '').toUpperCase()
    const file = (f.file_path || '').toLowerCase()
    const desc = (f.description || '').toLowerCase()
    const search = (filters.search || '').trim().toLowerCase()
    if (filters.severity !== 'ALL' && sev !== filters.severity) return false
    if (filters.owasp !== 'ALL' && owasp !== filters.owasp) return false
    if (search && !file.includes(search) && !desc.includes(search)) return false
    return true
  })

  return (
    <>
      {apiConnected === false && (
        <div className="error-banner">Cannot reach API. Ensure the backend is running.</div>
      )}

      {/* Dashboard Title */}
      <div className="dashboard-title-bar">
        <div>
          <h1 className="dashboard-title">Security Dashboard</h1>
          <span className="dashboard-subtitle">OWASPGuard</span>
        </div>
        <div className="dashboard-title-actions">
          <div className="user-chip">
            <span className="user-avatar">{user?.username?.[0]?.toUpperCase() || '?'}</span>
            <span className="user-name">{user?.username}</span>
            <span className={`user-role role-${(user?.role || '').toLowerCase()}`}>{user?.role}</span>
          </div>
          {stats && (
            <button type="button" className="export-button" onClick={handleExportPdf} disabled={!findings.length || exporting}>
              {exporting ? 'Exporting...' : 'Export PDF'}
            </button>
          )}
        </div>
      </div>

      {error && <div className="error-banner">{error}</div>}

      <SummaryCards findings={findings} severitySummary={severitySummary} />

      {stats && (
        <div className="stats-bar">
          <span className="stat">Files scanned: <strong>{stats.files_scanned ?? 0}</strong></span>
          <span className="stat">Duration: <strong>{stats.scan_duration?.toFixed(1) ?? 0}s</strong></span>
          <span className="stat">Source: <strong>{stats.source === 'github' ? 'GitHub' : stats.repo_url || 'Local'}</strong></span>
        </div>
      )}

      <AnalyticsPanel findings={findings} onScan={handleScan} loading={loading} />

      <ViolationsPanel findings={filteredFindings} onScan={handleScan} loading={loading} />
    </>
  )
}

/* ─── App Shell ─── */
function App() {
  const { user, loading, logout } = useAuth()

  if (loading) {
    return (
      <div className="app loading-screen">
        <div className="spinner" />
        <p style={{ color: 'var(--text-muted)', marginTop: 16 }}>Loading…</p>
      </div>
    )
  }

  if (!user) {
    return <div className="app"><LoginPage /></div>
  }

  // Logged-in users hitting '/' should go straight to the dashboard
  // We inject this redirect into the Routes below

  return (
    <div className="app">
      <Routes>
        {/* Root redirect for authenticated users */}
        <Route path="/" element={<Navigate to="/dashboard" replace />} />

        {/* All inner pages — sidebar + main content */}
        <Route
          path="/*"
          element={
            <div className="app-body">
              <Sidebar />
              <main className="main-content">
                <Routes>
                  <Route path="dashboard" element={<Dashboard />} />
                  <Route path="scans" element={<ScansPage />} />
                  <Route path="repos" element={<RepositoriesPage />} />
                  <Route path="analytics" element={<AnalyticsPage />} />
                  <Route path="settings" element={<SettingsPage />} />
                  <Route path="admin/members" element={user?.role === 'ADMIN' ? <MemberManagement /> : <Navigate to="/" />} />
                  {/* Fallback: redirect unknown inner routes to dashboard */}
                  <Route path="*" element={<Navigate to="dashboard" replace />} />
                </Routes>
              </main>
            </div>
          }
        />
      </Routes>
    </div>
  )
}

export default App
