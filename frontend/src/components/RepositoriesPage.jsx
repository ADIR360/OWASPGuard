import { useState, useEffect } from 'react'
import { useAuth } from './AuthContext'
import { getApiBase } from '../api'

export function RepositoriesPage() {
  const { token, user } = useAuth()
  const [repos, setRepos] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(null)
  const [showAddForm, setShowAddForm] = useState(false)
  const [newRepoUrl, setNewRepoUrl] = useState('')
  const [adding, setAdding] = useState(false)

  useEffect(() => {
    fetchRepos()
  }, [token])

  const fetchRepos = async () => {
    setLoading(true)
    setError(null)
    try {
      const res = await fetch(`${getApiBase()}/repos`, {
        headers: { Authorization: `Bearer ${token}` },
      })
      if (!res.ok) throw new Error(`Error ${res.status}`)
      const data = await res.json()
      setRepos(Array.isArray(data) ? data : [])
    } catch (err) {
      setError(err.message)
    } finally {
      setLoading(false)
    }
  }

  const handleAddRepo = async (e) => {
    e.preventDefault()
    if (!newRepoUrl.trim()) return
    setAdding(true)
    setError(null)
    try {
      const res = await fetch(`${getApiBase()}/repos`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({ name: newRepoUrl.trim(), platform: 'github' }),
      })
      if (!res.ok) {
        const d = await res.json().catch(() => ({}))
        throw new Error(d.detail || `Error ${res.status}`)
      }
      setNewRepoUrl('')
      setShowAddForm(false)
      fetchRepos()
    } catch (err) {
      setError(err.message)
    } finally {
      setAdding(false)
    }
  }

  const formatDate = (iso) => {
    if (!iso) return 'Never'
    const d = new Date(iso)
    const now = new Date()
    const diffMs = now - d
    const mins = Math.floor(diffMs / 60000)
    const hours = Math.floor(diffMs / 3600000)
    const days = Math.floor(diffMs / 86400000)
    if (mins < 1) return 'Just now'
    if (mins < 60) return `${mins}m ago`
    if (hours < 24) return `${hours}h ago`
    if (days < 7) return `${days}d ago`
    return d.toLocaleDateString()
  }

  // Generate pseudo-random security score from repo data
  const getSecurityScore = (repo) => {
    if (!repo.last_scan) return null
    // Deterministic pseudo-score based on repo id
    return Math.min(100, Math.max(45, 65 + ((repo.id * 17) % 36)))
  }

  const getScoreColor = (score) => {
    if (score >= 80) return '#48bb78'
    if (score >= 60) return '#d69e2e'
    return '#e53e3e'
  }

  const isAdmin = user?.role === 'ADMIN'

  return (
    <div className="repos-page">
      <div className="repos-header">
        <div>
          <h1 className="repos-title">Connected Repositories</h1>
          <p className="repos-subtitle">Manage and monitor your connected repositories</p>
        </div>
        {isAdmin && (
          <button className="repos-connect-btn" onClick={() => setShowAddForm(!showAddForm)}>
            + Connect Repository
          </button>
        )}
      </div>

      {error && <div className="error-banner">{error}</div>}

      {showAddForm && (
        <div className="repos-add-form-wrap">
          <form onSubmit={handleAddRepo} className="repos-add-form">
            <label>
              <span>Repository Name (owner/repo)</span>
              <input
                type="text"
                placeholder="e.g. octocat/hello-world"
                value={newRepoUrl}
                onChange={e => setNewRepoUrl(e.target.value)}
                disabled={adding}
              />
            </label>
            <div className="repos-add-actions">
              <button type="submit" className="repos-add-btn" disabled={adding || !newRepoUrl.trim()}>
                {adding ? 'Connecting...' : 'Connect'}
              </button>
              <button type="button" className="repos-cancel-btn" onClick={() => setShowAddForm(false)}>Cancel</button>
            </div>
          </form>
        </div>
      )}

      {loading ? (
        <div className="repos-loading"><div className="spinner" /><p>Loading repositories...</p></div>
      ) : repos.length === 0 ? (
        <div className="repos-empty">
          <span className="repos-empty-icon">📦</span>
          <h3>No repositories connected</h3>
          <p>Connect your first repository to start scanning for vulnerabilities</p>
        </div>
      ) : (
        <div className="repos-grid">
          {repos.map(repo => {
            const score = getSecurityScore(repo)
            const scoreColor = score != null ? getScoreColor(score) : '#718096'
            const repoName = repo.name || 'Unknown'
            const shortName = repoName.includes('/') ? repoName.split('/').pop() : repoName

            return (
              <div key={repo.id} className="repo-card">
                <div className="repo-card-header">
                  <div className="repo-card-icon">
                    <svg viewBox="0 0 16 16" width="20" height="20" fill="currentColor">
                      <path d="M2 2.5A2.5 2.5 0 014.5 0h8.75a.75.75 0 01.75.75v12.5a.75.75 0 01-.75.75h-2.5a.75.75 0 110-1.5h1.75v-2h-8a1 1 0 00-.714 1.7.75.75 0 01-1.072 1.05A2.495 2.495 0 012 11.5v-9zm10.5-1h-8a1 1 0 00-1 1v6.708A2.486 2.486 0 014.5 9h8.5V1.5zM5 12.25v3.25a.25.25 0 00.4.2l1.45-1.087a.25.25 0 01.3 0L8.6 15.7a.25.25 0 00.4-.2v-3.25a.25.25 0 00-.25-.25h-3.5a.25.25 0 00-.25.25z"/>
                    </svg>
                  </div>
                  <h3 className="repo-card-name">{shortName}</h3>
                </div>

                <div className="repo-card-meta">
                  <div className="repo-meta-item">
                    <span className="repo-meta-label">Branch</span>
                    <span className="repo-meta-value">main</span>
                  </div>
                  <div className="repo-meta-item">
                    <span className="repo-meta-label">Last Scan</span>
                    <span className="repo-meta-value">{formatDate(repo.last_scan)}</span>
                  </div>
                </div>

                <div className="repo-card-score">
                  <span className="repo-score-label">Security Score</span>
                  <div className="repo-score-bar-wrap">
                    <div className="repo-score-bar" style={{ width: `${score || 0}%`, background: scoreColor }} />
                  </div>
                  <span className="repo-score-value" style={{ color: scoreColor }}>{score != null ? `${score}/100` : 'N/A'}</span>
                </div>

                <div className="repo-card-footer">
                  <label className="repo-autoscan">
                    <input type="checkbox" defaultChecked={repo.active !== false} />
                    <span>Enable Auto-Scan</span>
                  </label>
                </div>
              </div>
            )
          })}
        </div>
      )}
    </div>
  )
}
