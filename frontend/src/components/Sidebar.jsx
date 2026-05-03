import { useState } from 'react'
import { Link, useLocation } from 'react-router-dom'
import { useAuth } from './AuthContext'

export function Sidebar() {
  const { user } = useAuth()
  const location = useLocation()

  const navItems = [
    { icon: '📊', label: 'Dashboard', path: '/' },
    { icon: '🔍', label: 'Scans', path: '/scans' },
    { icon: '📦', label: 'Repositories', path: '/repos' },
    { icon: '📈', label: 'Analytics', path: '/analytics' },
    { icon: '⚙️', label: 'Settings', path: '/settings' },
  ]

  return (
    <aside className="sidebar-icon">
      <div className="sidebar-icon-logo">
        <span className="sidebar-logo-mark">🛡️</span>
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
            <span className="sidebar-icon-emoji">👥</span>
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
  const [scanType, setScanType] = useState('')

  const canScan = user?.role === 'ADMIN' || user?.role === 'DEVELOPER'

  const handleSubmit = (e) => {
    e.preventDefault()
    onScan({
      mode: 'github',
      repoUrl,
      branch: branch || undefined,
      githubToken: githubToken || undefined,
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
          <span className="viewer-icon">🔒</span>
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
        <label>
          <span>Scan Type</span>
          <select value={scanType} onChange={(e) => setScanType(e.target.value)} disabled={loading}>
            <option value="">Select Type</option>
            <option value="full">Full Scan</option>
            <option value="quick">Quick Scan</option>
            <option value="deep">Deep Scan</option>
          </select>
        </label>
        <label>
          <span>GitHub Token <small style={{ opacity: 0.6 }}>(private repos)</small></span>
          <input
            type="password"
            placeholder="ghp_xxxxxxxxxxxx"
            value={githubToken}
            onChange={(e) => setGithubToken(e.target.value)}
            disabled={loading}
            autoComplete="off"
          />
        </label>
        <button type="submit" className="scan-run-button" disabled={loading}>
          {loading ? 'Scanning…' : 'Run Scan'}
        </button>
      </form>
    </div>
  )
}
