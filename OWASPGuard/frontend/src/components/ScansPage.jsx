import { useState, useEffect, useRef } from 'react'
import { useAuth } from './AuthContext'
import { getApiBase } from '../api'
import { useRefreshTick, RefreshIndicator } from './DataRefreshContext'

/* ── SVG Icons ── */
const SearchIcon = () => (
  <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
    <circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/>
  </svg>
)
const CheckIcon  = () => <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round"><polyline points="20 6 9 17 4 12"/></svg>
const XIcon      = () => <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
const ClockIcon  = () => <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg>
const EmptyIcon  = () => <svg width="48" height="48" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.2" strokeLinecap="round" strokeLinejoin="round"><path d="M16 4h2a2 2 0 012 2v14a2 2 0 01-2 2H6a2 2 0 01-2-2V6a2 2 0 012-2h2"/><rect x="8" y="2" width="8" height="4" rx="1"/></svg>

/* ── Helpers ── */
function fmtDuration(scan) {
  // Primary: use scan_meta.scan_duration (seconds, stored as float)
  const meta = scan.meta || scan.scan_meta || {}
  const metaSecs = meta.scan_duration
  if (metaSecs != null && metaSecs > 0) {
    const s = Math.round(metaSecs)
    if (s < 60)  return `${s}s`
    const m = Math.floor(s / 60)
    const r = s % 60
    return r > 0 ? `${m}m ${r}s` : `${m}m`
  }
  // Fallback: timestamp diff
  if (scan.started_at && scan.finished_at) {
    const diff = Math.round((new Date(scan.finished_at) - new Date(scan.started_at)) / 1000)
    if (diff > 0) {
      if (diff < 60)  return `${diff}s`
      const m = Math.floor(diff / 60)
      const r = diff % 60
      return r > 0 ? `${m}m ${r}s` : `${m}m`
    }
  }
  return '—'
}

function fmtDate(iso) {
  if (!iso) return '—'
  const d   = new Date(iso)
  const now = new Date()
  const ms  = now - d
  const hrs = Math.floor(ms / 3_600_000)
  const days = Math.floor(ms / 86_400_000)
  if (hrs  < 1)  return 'Just now'
  if (hrs  < 24) return `${hrs}h ago`
  if (days < 7)  return `${days}d ago`
  return d.toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' })
}

function statusBadge(status) {
  const s = (status || '').toLowerCase()
  if (s === 'done' || s === 'success' || s === 'completed')
    return { cls: 'badge-done',    label: 'Completed', Icon: CheckIcon }
  if (s === 'running' || s === 'in_progress')
    return { cls: 'badge-running', label: 'Running',   Icon: ClockIcon }
  if (s === 'failed'  || s === 'error')
    return { cls: 'badge-failed',  label: 'Failed',    Icon: XIcon }
  return     { cls: 'badge-unknown',label: status || 'Unknown', Icon: () => <span className="dot-grey"/> }
}

/* ── Source chip ── */
function SourceChip({ scan }) {
  const meta = scan.meta || {}
  const src  = meta.source || scan.source || ''
  if (src === 'github') return <span className="scan-source-chip github">GitHub</span>
  if (src === 'gitlab') return <span className="scan-source-chip gitlab">GitLab</span>
  return <span className="scan-source-chip local">Local</span>
}

/* ══════════════════════════════════════════════════════════════ */
export function ScansPage() {
  const { token }    = useAuth()
  const tick         = useRefreshTick()
  const [scans,    setScans]   = useState([])
  const [loading,  setLoading] = useState(true)
  const [error,    setError]   = useState(null)
  const [search,   setSearch]  = useState('')
  const [filterStatus, setFilterStatus] = useState('ALL')
  const fastRef = useRef(null)

  /* ── fetch ── */
  const fetchScans = async (silent = false) => {
    if (!silent) setLoading(true)
    setError(null)
    try {
      const res = await fetch(`${getApiBase()}/scans?limit=200&_t=${Date.now()}`, {
        headers: {
          Authorization: `Bearer ${token}`,
          'Cache-Control': 'no-cache',
          'Pragma': 'no-cache',
        },
        cache: 'no-store',
      })
      if (!res.ok) throw new Error(`Server error ${res.status}`)
      const data = await res.json()
      const list = Array.isArray(data) ? data : data.scans || []
      setScans(list)

      // Fast-poll (5 s) while any scan is RUNNING
      const hasRunning = list.some(s => {
        const st = (s.status || '').toLowerCase()
        return st === 'running' || st === 'in_progress'
      })
      if (hasRunning && !fastRef.current) {
        fastRef.current = setInterval(() => fetchScans(true), 5_000)
      } else if (!hasRunning && fastRef.current) {
        clearInterval(fastRef.current); fastRef.current = null
      }
    } catch (e) {
      setError(e.message)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => { if (token) fetchScans() }, [token, tick]) // eslint-disable-line
  useEffect(() => () => clearInterval(fastRef.current),       [])

  /* ── filter ── */
  const visible = scans.filter(s => {
    const st = (s.status || '').toLowerCase()
    if (filterStatus !== 'ALL') {
      if (filterStatus === 'COMPLETED' && !(st === 'done' || st === 'success' || st === 'completed')) return false
      if (filterStatus === 'RUNNING'   && !(st === 'running' || st === 'in_progress')) return false
      if (filterStatus === 'FAILED'    && !(st === 'failed'  || st === 'error')) return false
    }
    if (!search.trim()) return true
    const q = search.toLowerCase()
    return (
      (s.repo || '').toLowerCase().includes(q) ||
      String(s.id).includes(q) ||
      st.includes(q) ||
      ((s.meta?.source || s.source || '')).toLowerCase().includes(q)
    )
  })

  /* ── summary counts ── */
  const totalFindings = scans.reduce((acc, s) => {
    const sev = s.severity || {}
    return acc + ((sev.CRITICAL||0) + (sev.HIGH||0) + (sev.MEDIUM||0) + (sev.LOW||0) + (sev.INFO||0))
  }, 0)
  const runningCount = scans.filter(s => {
    const st = (s.status||'').toLowerCase()
    return st === 'running' || st === 'in_progress'
  }).length

  /* ── render ── */
  return (
    <div className="scans-page">

      {/* ── Header ── */}
      <div className="scans-header">
        <div className="scans-header-left">
          <h1 className="scans-title">Scan History</h1>
          <div className="scans-meta-row">
            <span className="scans-count-pill">{scans.length} scans</span>
            {runningCount > 0 && (
              <span className="scans-running-pill">
                <span className="pulse-dot-green"/>
                {runningCount} running
              </span>
            )}
            <span className="scans-findings-pill">{totalFindings.toLocaleString()} findings total</span>
          </div>
        </div>
        <div className="scans-header-right">
          <RefreshIndicator loading={loading} />

          {/* Status filter */}
          <div className="scans-status-filter">
            {['ALL','COMPLETED','RUNNING','FAILED'].map(f => (
              <button
                key={f}
                className={`status-filter-btn ${filterStatus === f ? 'active' : ''}`}
                onClick={() => setFilterStatus(f)}
              >
                {f === 'ALL' ? 'All' : f[0] + f.slice(1).toLowerCase()}
              </button>
            ))}
          </div>

          <div className="scans-search-wrap">
            <span className="scans-search-icon"><SearchIcon/></span>
            <input
              type="text"
              className="scans-search"
              placeholder="Search repo, ID, status…"
              value={search}
              onChange={e => setSearch(e.target.value)}
            />
          </div>

          <button className="scans-new-btn" onClick={() => window.location.href = '/repos'}>
            + New Scan
          </button>
        </div>
      </div>

      {error && <div className="error-banner">⚠️ {error}</div>}

      {/* ── Table ── */}
      {loading ? (
        <div className="scans-loading"><div className="spinner"/><p>Loading scans…</p></div>
      ) : visible.length === 0 ? (
        <div className="scans-empty">
          <EmptyIcon/>
          <h3>{search || filterStatus !== 'ALL' ? 'No matching scans' : 'No scans yet'}</h3>
          <p>{search ? 'Try a different search' : filterStatus !== 'ALL' ? 'Change the filter above' : 'Run your first scan from Repositories'}</p>
        </div>
      ) : (
        <div className="scans-table-wrap">
          <table className="scans-table">
            <thead>
              <tr>
                <th>ID</th>
                <th>Repository</th>
                <th>Source</th>
                <th>Status</th>
                <th>Duration</th>
                <th>Files</th>
                <th className="sev-col critical-col">Critical</th>
                <th className="sev-col high-col">High</th>
                <th className="sev-col medium-col">Medium</th>
                <th className="sev-col low-col">Low</th>
                <th className="sev-col total-col">Total</th>
                <th>Date</th>
              </tr>
            </thead>
            <tbody>
              {visible.map(s => {
                const bd  = statusBadge(s.status)
                const sev = s.severity || {}
                const meta = s.meta || {}
                const total = s.total_vulnerabilities ||
                  (sev.CRITICAL||0)+(sev.HIGH||0)+(sev.MEDIUM||0)+(sev.LOW||0)+(sev.INFO||0)
                const files = meta.files_scanned ?? '—'
                const branch = meta.branch ? `  ${meta.branch}` : ''
                const repoName = (s.repo || s.source || '—').split('/').slice(-2).join('/')

                return (
                  <tr key={s.id} className={`scans-row ${bd.cls}`}>
                    <td className="scan-id-cell">
                      <span className="scan-id-badge">S-{s.id}</span>
                    </td>

                    <td className="scan-repo-cell">
                      <div className="repo-name-main" title={s.repo || ''}>
                        {repoName}
                      </div>
                      {branch && <div className="repo-branch-sub">{branch}</div>}
                    </td>

                    <td><SourceChip scan={s}/></td>

                    <td>
                      <span className={`scan-status-badge ${bd.cls}`}>
                        <bd.Icon/> {bd.label}
                      </span>
                    </td>

                    <td className="scan-duration-cell">
                      {fmtDuration(s)}
                    </td>

                    <td className="scan-files-cell">
                      {files}
                    </td>

                    <td className="sev-cell">
                      {(sev.CRITICAL||0) > 0
                        ? <span className="sev-badge sev-critical">{sev.CRITICAL}</span>
                        : <span className="sev-zero">0</span>}
                    </td>
                    <td className="sev-cell">
                      {(sev.HIGH||0) > 0
                        ? <span className="sev-badge sev-high">{sev.HIGH}</span>
                        : <span className="sev-zero">0</span>}
                    </td>
                    <td className="sev-cell">
                      {(sev.MEDIUM||0) > 0
                        ? <span className="sev-badge sev-medium">{sev.MEDIUM}</span>
                        : <span className="sev-zero">0</span>}
                    </td>
                    <td className="sev-cell">
                      {(sev.LOW||0) > 0
                        ? <span className="sev-badge sev-low">{sev.LOW}</span>
                        : <span className="sev-zero">0</span>}
                    </td>
                    <td className="sev-cell">
                      <span className={`total-badge ${total > 0 ? 'has-findings' : 'no-findings'}`}>
                        {total}
                      </span>
                    </td>

                    <td className="scan-date-cell">{fmtDate(s.started_at || s.finished_at)}</td>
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
