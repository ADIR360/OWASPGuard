import { useState, useCallback, useEffect, useRef } from 'react'
import { Routes, Route, Navigate } from 'react-router-dom'
import './App.css'
import { Sidebar } from './components/Sidebar'
import { ViolationsPanel } from './components/ViolationsPanel'
import { SummaryCards } from './components/SummaryCards'
import { AnalyticsPanel } from './components/AnalyticsPanel'
import { FilterBar } from './components/FilterBar'
import { LoginPage } from './components/LoginPage'
import { MemberManagement } from './components/MemberManagement'
import { SettingsPage } from './components/SettingsPage'
import { ScansPage } from './components/ScansPage'
import { RepositoriesPage } from './components/RepositoriesPage'
import { AnalyticsPage } from './components/AnalyticsPage'
import { LandingPage } from './components/LandingPage'
import { useAuth } from './components/AuthContext'
import { useManualRefresh, RefreshIndicator } from './components/DataRefreshContext'
import { runScan, getApiBase, downloadPdfReport } from './api'

/* Filter: exclude AI-confirmed FPs >60% confidence, FIXED/IGNORED status.
   ML confidence filter is intentionally very permissive (< 0.05 only) to match
   the server-side _fp_base_query threshold — most scanners don't produce meaningful
   ml_confidence so we never filter on it unless it's essentially zero-noise. */
function filterFalsePositives(findings) {
  return findings.filter(f => {
    if (f.status === 'FIXED' || f.status === 'IGNORED') return false
    // Exclude AI-confirmed false positives above 60% confidence
    if (f.ai_verdict === 'FALSE_POSITIVE' && f.ai_confidence != null && f.ai_confidence > 0.60) return false
    // Only exclude unverified findings if ML confidence is truly near-zero AND non-zero
    // (ml_confidence = 0.0 means "not scored", not "bad finding")
    if (!f.ai_verdict && f.ml_confidence != null && f.ml_confidence > 0 && f.ml_confidence < 0.05) return false
    return true
  })
}

/* Build query string from active filter state */
function buildFilterQuery(filters) {
  const params = new URLSearchParams()
  params.set('limit', '500')
  if (filters.severity && filters.severity !== 'ALL') params.set('severity', filters.severity)
  if (filters.owasp && filters.owasp !== 'ALL') params.set('owasp_category', filters.owasp)
  if (filters.scan_type && filters.scan_type !== 'ALL') params.set('scan_type', filters.scan_type)
  if (filters.repo_id && filters.repo_id !== 'ALL') params.set('repo_id', String(filters.repo_id))
  if (filters.search && filters.search.trim()) params.set('search', filters.search.trim())
  return params.toString()
}

/* ─── Dashboard ─── */
function Dashboard() {
  const { user, token } = useAuth()
  const [findings, setFindings] = useState([])
  const [severitySummary, setSeveritySummary] = useState(null)
  const [stats, setStats] = useState(null)
  const [loading, setLoading] = useState(false)
  const [filterLoading, setFilterLoading] = useState(false)
  const [error, setError] = useState(null)
  const [filters, setFilters] = useState({
    severity: 'ALL', owasp: 'ALL', scan_type: 'ALL', repo_id: 'ALL', search: '',
  })
  const [apiConnected, setApiConnected] = useState(null)
  const [categorized, setCategorized] = useState({})
  const [exporting, setExporting] = useState(false)
  const abortRef = useRef(null)
  // fetchSeq: increment to trigger a re-fetch without mutating filters
  const [fetchSeq, setFetchSeq] = useState(0)

  // Global refresh tick (5-min auto-poll + manual)
  const { tick, refresh: globalRefresh } = useManualRefresh()

  // Check API health once
  useEffect(() => {
    fetch(`${getApiBase()}/health`, { cache: 'no-store' })
      .then(r => r.ok ? setApiConnected(true) : setApiConnected(false))
      .catch(() => setApiConnected(false))
  }, [])

  // Re-fetch on fetchSeq change (triggered by filter changes, tick, or manual refresh)
  useEffect(() => {
    if (!token) return
    if (abortRef.current) abortRef.current.abort()
    const ctrl = new AbortController()
    abortRef.current = ctrl

    setFilterLoading(true)
    const qs = buildFilterQuery(filters)
    const base = getApiBase()
    const headers = {
      Authorization: `Bearer ${token}`,
      'Cache-Control': 'no-cache',
      'Pragma': 'no-cache',
    }

    Promise.all([
      fetch(`${base}/dashboard/findings?${qs}&_t=${Date.now()}`, { headers, signal: ctrl.signal, cache: 'no-store' }),
      fetch(`${base}/stats?_t=${Date.now()}`, { headers, signal: ctrl.signal, cache: 'no-store' }),
    ])
      .then(async ([r1, r2]) => {
        const data = r1.ok ? await r1.json() : {}
        const statsData = r2.ok ? await r2.json() : null
        setFindings(filterFalsePositives(data.findings || []))
        if (data.severity_summary) setSeveritySummary(data.severity_summary)
        if (statsData) {
          setStats(statsData)
          if (!data.severity_summary && statsData.by_severity) setSeveritySummary(statsData.by_severity)
        }
      })
      .catch(err => { if (err.name !== 'AbortError') console.error('[Dashboard] fetch error:', err) })
      .finally(() => setFilterLoading(false))

    return () => ctrl.abort()
  }, [token, filters, fetchSeq])  // eslint-disable-line react-hooks/exhaustive-deps

  // Trigger re-fetch on global tick (auto-poll or manual refresh button)
  useEffect(() => {
    setFetchSeq(s => s + 1)
  }, [tick])

  const refreshDashboard = useCallback(() => {
    globalRefresh()          // bumps global tick → ScansPage + ReposPage also re-fetch
    setFetchSeq(s => s + 1) // immediately re-fetch dashboard without waiting for tick
  }, [globalRefresh])

  const handleScan = useCallback(async (options) => {
    setLoading(true)
    setError(null)
    try {
      await runScan(undefined, options, token)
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
          <RefreshIndicator loading={filterLoading} />
          <div className="user-chip">
            <span className="user-avatar">{user?.username?.[0]?.toUpperCase() || '?'}</span>
            <span className="user-name">{user?.username}</span>
            <span className={`user-role role-${(user?.role || '').toLowerCase()}`}>{user?.role}</span>
          </div>
          {stats && (
            <button
              type="button"
              className="export-button"
              onClick={handleExportPdf}
              disabled={!findings.length || exporting}
            >
              {exporting ? 'Exporting…' : 'Export PDF'}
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

      <AnalyticsPanel findings={findings} severitySummary={severitySummary} onScan={handleScan} loading={loading} />

      {/* Filter Bar */}
      <FilterBar
        filters={filters}
        onChange={setFilters}
        resultCount={findings.length}
        loading={filterLoading}
      />

      <ViolationsPanel findings={findings} onScan={handleScan} loading={loading || filterLoading} />
    </>
  )
}

/* ─── App Shell ─── */
function App() {
  const { user, loading } = useAuth()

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

  return (
    <div className="app">
      <Routes>
        <Route path="/" element={<Navigate to="/home" replace />} />
        <Route path="/home" element={<LandingPage />} />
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
