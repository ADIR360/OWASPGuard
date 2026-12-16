import { useState } from 'react'
import { Link, useLocation } from 'react-router-dom'
import { useAuth } from './AuthContext'
import { ScannerPipelineSelector, SCANNER_PIPELINES } from './ScannerPipelineSelector'

/* ── SVG Icons ── */
const icons = {
  shield: (
    <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
    </svg>
  ),
  home: (
    <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <path d="M3 9l9-7 9 7v11a2 2 0 01-2 2H5a2 2 0 01-2-2z" />
      <polyline points="9 22 9 12 15 12 15 22" />
    </svg>
  ),
  dashboard: (
    <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <rect x="3" y="3" width="7" height="7" rx="1" />
      <rect x="14" y="3" width="7" height="7" rx="1" />
      <rect x="3" y="14" width="7" height="7" rx="1" />
      <rect x="14" y="14" width="7" height="7" rx="1" />
    </svg>
  ),
  scan: (
    <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <circle cx="11" cy="11" r="8" />
      <line x1="21" y1="21" x2="16.65" y2="16.65" />
    </svg>
  ),
  repos: (
    <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <path d="M22 19a2 2 0 01-2 2H4a2 2 0 01-2-2V5a2 2 0 012-2h5l2 3h9a2 2 0 012 2z" />
    </svg>
  ),
  analytics: (
    <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <line x1="18" y1="20" x2="18" y2="10" />
      <line x1="12" y1="20" x2="12" y2="4" />
      <line x1="6" y1="20" x2="6" y2="14" />
    </svg>
  ),
  settings: (
    <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <circle cx="12" cy="12" r="3" />
      <path d="M19.4 15a1.65 1.65 0 00.33 1.82l.06.06a2 2 0 010 2.83 2 2 0 01-2.83 0l-.06-.06a1.65 1.65 0 00-1.82-.33 1.65 1.65 0 00-1 1.51V21a2 2 0 01-4 0v-.09A1.65 1.65 0 009 19.4a1.65 1.65 0 00-1.82.33l-.06.06a2 2 0 01-2.83-2.83l.06-.06A1.65 1.65 0 004.68 15a1.65 1.65 0 00-1.51-1H3a2 2 0 010-4h.09A1.65 1.65 0 004.6 9a1.65 1.65 0 00-.33-1.82l-.06-.06a2 2 0 012.83-2.83l.06.06A1.65 1.65 0 009 4.68a1.65 1.65 0 001-1.51V3a2 2 0 014 0v.09a1.65 1.65 0 001 1.51 1.65 1.65 0 001.82-.33l.06-.06a2 2 0 012.83 2.83l-.06.06A1.65 1.65 0 0019.4 9a1.65 1.65 0 001.51 1H21a2 2 0 010 4h-.09a1.65 1.65 0 00-1.51 1z" />
    </svg>
  ),
  members: (
    <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <path d="M17 21v-2a4 4 0 00-4-4H5a4 4 0 00-4 4v2" />
      <circle cx="9" cy="7" r="4" />
      <path d="M23 21v-2a4 4 0 00-3-3.87" />
      <path d="M16 3.13a4 4 0 010 7.75" />
    </svg>
  ),
  lock: (
    <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <rect x="3" y="11" width="18" height="11" rx="2" ry="2" />
      <path d="M7 11V7a5 5 0 0110 0v4" />
    </svg>
  ),
}

export function Sidebar() {
  const { user } = useAuth()
  const location = useLocation()

  const navItems = [
    { icon: icons.home, label: 'Home', path: '/' },
    { icon: icons.dashboard, label: 'Dashboard', path: '/dashboard' },
    { icon: icons.scan, label: 'Scans', path: '/scans' },
    { icon: icons.repos, label: 'Repositories', path: '/repos' },
    { icon: icons.analytics, label: 'Analytics', path: '/analytics' },
    { icon: icons.settings, label: 'Settings', path: '/settings' },
  ]

  return (
    <aside className="sidebar-icon">
      <div className="sidebar-icon-logo">
        <span className="sidebar-logo-mark">{icons.shield}</span>
      </div>
      <nav className="sidebar-icon-nav">
        {navItems.map((item, i) => (
          <Link
            key={i}
            to={item.path}
            className={`sidebar-icon-item ${location.pathname === item.path ? 'active' : ''}`}
            title={item.label}
          >
            <span className="sidebar-icon-emoji">{item.icon}</span>
            <span className="sidebar-icon-label">{item.label}</span>
          </Link>
        ))}
        {user?.role === 'ADMIN' && (
          <Link
            to="/admin/members"
            className={`sidebar-icon-item ${location.pathname === '/admin/members' ? 'active' : ''}`}
            title="Members"
          >
            <span className="sidebar-icon-emoji">{icons.members}</span>
            <span className="sidebar-icon-label">Members</span>
          </Link>
        )}
      </nav>
    </aside>
  )
}

/* ── Scan Source Form (now a standalone component used in main content area) ── */
export function ScanSourceForm({ onScan, loading }) {
  const { user } = useAuth()
  const [repoUrl, setRepoUrl] = useState('')
  const [branch, setBranch] = useState('')
  const [githubToken, setGithubToken] = useState('')
  const [selectedComponents, setSelectedComponents] = useState(
    () => SCANNER_PIPELINES.map(({ id }) => id),
  )

  const canScan = user?.role === 'ADMIN' || user?.role === 'DEVELOPER'

  const handleSubmit = (e) => {
    e.preventDefault()
    onScan({
      mode: 'github',
      repoUrl,
      branch: branch || undefined,
      githubToken: githubToken || undefined,
      components: selectedComponents,
      languages: ['python', 'javascript'],
      maxWorkers: 4,
      useOnlineCve: true,
    })
  }

  if (!canScan) {
    return (
      <div className="scan-source-card">
        <h3>Scan Source</h3>
        <div className="viewer-notice">
          <span className="viewer-icon">{icons.lock}</span>
          <p>You have <strong>Viewer</strong> access.</p>
        </div>
      </div>
    )
  }

  return (
    <div className="scan-source-card">
      <h3>Scan Source</h3>
      <form onSubmit={handleSubmit} className="scan-source-form">
        <label>
          <span>Repository URL</span>
          <input
            type="text"
            placeholder="https://www.github.com/repository/"
            value={repoUrl}
            onChange={(e) => setRepoUrl(e.target.value)}
            disabled={loading}
          />
        </label>
        <label>
          <span>Branch</span>
          <input
            type="text"
            placeholder="branch"
            value={branch}
            onChange={(e) => setBranch(e.target.value)}
            disabled={loading}
          />
        </label>
        <ScannerPipelineSelector
          selectedComponents={selectedComponents}
          onChange={setSelectedComponents}
          disabled={loading}
        />
        <label>
          <span>GitHub Token <small style={{opacity:0.6}}>(private repos)</small></span>
          <input
            type="password"
            placeholder="ghp_xxxxxxxxxxxx"
            value={githubToken}
            onChange={(e) => setGithubToken(e.target.value)}
            disabled={loading}
            autoComplete="off"
          />
        </label>
        <button type="submit" className="scan-run-button" disabled={loading || selectedComponents.length === 0}>
          {loading ? 'Scanning...' : 'Run Scan'}
        </button>
      </form>
    </div>
  )
}
