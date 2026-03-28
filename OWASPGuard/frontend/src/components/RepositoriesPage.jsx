import { useState, useEffect } from 'react'
import { useAuth } from './AuthContext'
import { getApiBase } from '../api'
import { VulnerabilityModal } from './VulnerabilityModal'

/* ── SVG Icons ── */
const RepoIcon = () => (
  <svg viewBox="0 0 16 16" width="20" height="20" fill="currentColor">
    <path d="M2 2.5A2.5 2.5 0 014.5 0h8.75a.75.75 0 01.75.75v12.5a.75.75 0 01-.75.75h-2.5a.75.75 0 110-1.5h1.75v-2h-8a1 1 0 00-.714 1.7.75.75 0 01-1.072 1.05A2.495 2.495 0 012 11.5v-9zm10.5-1h-8a1 1 0 00-1 1v6.708A2.486 2.486 0 014.5 9h8.5V1.5zM5 12.25v3.25a.25.25 0 00.4.2l1.45-1.087a.25.25 0 01.3 0L8.6 15.7a.25.25 0 00.4-.2v-3.25a.25.25 0 00-.25-.25h-3.5a.25.25 0 00-.25.25z"/>
  </svg>
)
const PackageIcon = () => (
  <svg width="40" height="40" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round">
    <line x1="16.5" y1="9.4" x2="7.5" y2="4.21" />
    <path d="M21 16V8a2 2 0 00-1-1.73l-7-4a2 2 0 00-2 0l-7 4A2 2 0 003 8v8a2 2 0 001 1.73l7 4a2 2 0 002 0l7-4A2 2 0 0021 16z" />
    <polyline points="3.27 6.96 12 12.01 20.73 6.96" />
    <line x1="12" y1="22.08" x2="12" y2="12" />
  </svg>
)
const CheckCircleIcon = () => (
  <svg width="40" height="40" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round">
    <path d="M22 11.08V12a10 10 0 11-5.93-9.14" />
    <polyline points="22 4 12 14.01 9 11.01" />
  </svg>
)
const ArrowLeftIcon = () => (
  <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
    <line x1="19" y1="12" x2="5" y2="12" /><polyline points="12 19 5 12 12 5" />
  </svg>
)

export function RepositoriesPage() {
  const { token, user } = useAuth()
  const [repos, setRepos] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(null)
  const [showAddForm, setShowAddForm] = useState(false)
  const [newRepoUrl, setNewRepoUrl] = useState('')
  const [adding, setAdding] = useState(false)

  // Detail view state
  const [selectedRepo, setSelectedRepo] = useState(null)
  const [repoFindings, setRepoFindings] = useState([])
  const [repoSeverity, setRepoSeverity] = useState({})
  const [detailLoading, setDetailLoading] = useState(false)
  const [selectedVulnId, setSelectedVulnId] = useState(null)
  const [selectedVulnData, setSelectedVulnData] = useState(null)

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

  const handleRepoClick = async (repo) => {
    setSelectedRepo(repo)
    setDetailLoading(true)
    setRepoFindings([])
    setRepoSeverity({})
    try {
      const res = await fetch(`${getApiBase()}/repos/${repo.id}/findings`, {
        headers: { Authorization: `Bearer ${token}` },
      })
      if (!res.ok) throw new Error(`Error ${res.status}`)
      const data = await res.json()
      setRepoFindings(data.findings || [])
      setRepoSeverity(data.severity_summary || {})
    } catch (err) {
      setError(err.message)
    } finally {
      setDetailLoading(false)
    }
  }

  const handleFindingClick = (finding) => {
    if (finding.id) {
      setSelectedVulnId(finding.id)
      setSelectedVulnData(null)
    } else {
      setSelectedVulnId(null)
      setSelectedVulnData(finding)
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

  const isAdmin = user?.role === 'ADMIN'

  // DETAIL VIEW
  if (selectedRepo) {
    const totalFindings = repoFindings.length
    const sevCounts = repoSeverity
    return (
      <div className="repos-page">
        <div className="repos-header">
          <div>
            <button className="repos-back-btn" onClick={() => setSelectedRepo(null)}>
              <ArrowLeftIcon /> Back to Repositories
            </button>
            <h1 className="repos-title">{selectedRepo.name}</h1>
            <p className="repos-subtitle">
              Last scanned: {formatDate(selectedRepo.last_scan)} &middot; {totalFindings} finding{totalFindings !== 1 ? 's' : ''}
            </p>
          </div>
        </div>

        <div className="summary-cards" style={{ marginBottom: 24 }}>
          {[
            { label: 'Total', value: totalFindings, color: '#3182ce', className: 'card-total' },
            { label: 'Critical', value: sevCounts.CRITICAL || 0, color: '#e53e3e', className: 'card-critical' },
            { label: 'High', value: sevCounts.HIGH || 0, color: '#dd6b20', className: 'card-high' },
            { label: 'Medium', value: sevCounts.MEDIUM || 0, color: '#d69e2e', className: 'card-medium' },
            { label: 'Low', value: sevCounts.LOW || 0, color: '#38a169', className: 'card-low' },
          ].map((card) => (
            <div key={card.label} className={`card ${card.className}`} style={{ borderLeft: `3px solid ${card.color}` }}>
              <span className="card-label">{card.label}</span>
              <span className="card-value">{card.value}</span>
            </div>
          ))}
        </div>

        {detailLoading ? (
          <div className="repos-loading"><div className="spinner" /><p>Loading findings...</p></div>
        ) : repoFindings.length === 0 ? (
          <div className="repos-empty">
            <span className="repos-empty-icon"><CheckCircleIcon /></span>
            <h3>No vulnerabilities found</h3>
            <p>This repository has no findings from scans</p>
          </div>
        ) : (
          <section className="violations-panel">
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Severity</th>
                    <th>Type</th>
                    <th>File</th>
                    <th>Line</th>
                    <th>Description</th>
                    <th></th>
                  </tr>
                </thead>
                <tbody>
                  {repoFindings.map((f, i) => (
                    <tr key={f.id || i} className="clickable-row" onClick={() => handleFindingClick(f)}>
                      <td>
                        <span className={`badge severity-${(f.severity || 'info').toLowerCase()}`}>
                          {(f.severity || 'N/A').toUpperCase()}
                        </span>
                      </td>
                      <td>{f.scan_type || f.owasp_category || 'N/A'}</td>
                      <td className="file-cell">
                        {(f.file_path || '').split(/[/\\]/).pop() || 'N/A'}
                      </td>
                      <td>{f.line_number ?? 'N/A'}</td>
                      <td className="desc-cell">
                        {((f.description || '').length > 80
                          ? (f.description || '').slice(0, 80) + '\u2026'
                          : f.description || 'N/A')}
                      </td>
                      <td className="arrow-cell">&rarr;</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        )}

        {selectedVulnId && (
          <VulnerabilityModal vulnId={selectedVulnId} onClose={() => setSelectedVulnId(null)} />
        )}
        {selectedVulnData && (
          <VulnerabilityModal vulnData={selectedVulnData} onClose={() => setSelectedVulnData(null)} />
        )}
      </div>
    )
  }

  // LIST VIEW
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
          <span className="repos-empty-icon"><PackageIcon /></span>
          <h3>No repositories connected</h3>
          <p>Connect your first repository to start scanning for vulnerabilities</p>
        </div>
      ) : (
        <div className="repos-grid">
          {repos.map(repo => {
            const repoName = repo.name || 'Unknown'
            const shortName = repoName.includes('/') ? repoName.split('/').pop() : repoName

            return (
              <div key={repo.id} className="repo-card" onClick={() => handleRepoClick(repo)} style={{ cursor: 'pointer' }}>
                <div className="repo-card-header">
                  <div className="repo-card-icon">
                    <RepoIcon />
                  </div>
                  <h3 className="repo-card-name">{shortName}</h3>
                </div>

                <div className="repo-card-meta">
                  <div className="repo-meta-item">
                    <span className="repo-meta-label">Last Scan</span>
                    <span className="repo-meta-value">{formatDate(repo.last_scan)}</span>
                  </div>
                  <div className="repo-meta-item">
                    <span className="repo-meta-label">Findings</span>
                    <span className="repo-meta-value">{repo.finding_count ?? 0}</span>
                  </div>
                </div>

                <div className="repo-card-footer">
                  <span className="repo-meta-label">Scans: {repo.scan_count ?? 0}</span>
                  <label className="repo-autoscan" onClick={e => e.stopPropagation()}>
                    <input type="checkbox" defaultChecked={repo.active !== false} />
                    <span>Auto-Scan</span>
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
