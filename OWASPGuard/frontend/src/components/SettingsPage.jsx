import { useState, useEffect } from 'react'
import { useAuth } from './AuthContext'
import { connectGitHub, disconnectGitHub, getGitHubStatus, getApiBase } from '../api'
import { AIReviewTab } from './AIReviewTab'
import { ScanQueuePanel } from './RepositoriesPage'

const TABS = [
  { key: 'profile',      label: 'Profile',       icon: '👤' },
  { key: 'integrations', label: 'Integrations',  icon: '🔗' },
  { key: 'aireview',    label: 'AI Review',     icon: '🤖' },
  { key: 'scanqueue',   label: 'Scan Queue',    icon: '⏱' },
  { key: 'apikeys',      label: 'API Keys',       icon: '🔑' },
  { key: 'notifications',label: 'Notifications',  icon: '🔔' },
]

export function SettingsPage() {
  const { user, token, logout } = useAuth()
  const [activeTab, setActiveTab] = useState('integrations')
  const [repos, setRepos] = useState([])

  // Pre-fetch repos so ScanQueuePanel's Repositories tab is populated
  useEffect(() => {
    if (!token) return
    fetch(`${getApiBase()}/repos`, { headers: { Authorization: `Bearer ${token}` } })
      .then(r => r.ok ? r.json() : [])
      .then(d => setRepos(Array.isArray(d) ? d : []))
      .catch(() => {})
  }, [token])

  return (
    <div className="settings-page">
      <div className="settings-header">
        <h1 className="settings-title">Settings</h1>
        <p className="settings-subtitle">Manage your account, integrations, and platform preferences</p>
      </div>

      <div className="settings-body">
        <nav className="settings-tabs-nav">
          {TABS.map(t => (
            <button
              key={t.key}
              className={`settings-tab-btn ${activeTab === t.key ? 'active' : ''}`}
              onClick={() => setActiveTab(t.key)}
            >
              <span className="settings-tab-icon">{t.icon}</span>
              {t.label}
            </button>
          ))}
        </nav>

        <div className="settings-content">
          {activeTab === 'profile'       && <ProfileTab user={user} onLogout={logout} />}
          {activeTab === 'integrations'  && <IntegrationsTab authToken={token} />}
          {activeTab === 'aireview'      && <AIReviewTab authToken={token} userRole={user?.role} />}
          {activeTab === 'scanqueue'     && (
            <ScanQueuePanel
              authToken={token}
              isAdmin={user?.role === 'ADMIN'}
              repos={repos}
            />
          )}
          {activeTab === 'apikeys'       && <PlaceholderTab title="API Keys" icon="🔑" text="Generate API keys for CI/CD pipelines and programmatic access." />}
          {activeTab === 'notifications' && <PlaceholderTab title="Notifications" icon="🔔" text="Configure email and in-app notification preferences." />}
        </div>
      </div>
    </div>
  )
}

/* ── Profile Tab ──────────────────────────────────────────────────────────── */
function ProfileTab({ user, onLogout }) {
  const [confirm, setConfirm] = useState(false)
  return (
    <div className="settings-profile">
      <h2 className="settings-section-title">Profile Information</h2>
      <div className="settings-profile-card">
        <div className="settings-profile-avatar">{user?.username?.[0]?.toUpperCase() || '?'}</div>
        <div className="settings-profile-info">
          {[
            ['Username', user?.username],
            ['Email',    user?.email],
            ['Role',     user?.role],
            ['Member Since', user?.created_at ? new Date(user.created_at).toLocaleDateString() : null],
          ].map(([label, val]) => (
            <div key={label} className="settings-info-row">
              <span className="settings-info-label">{label}</span>
              <span className="settings-info-value">{val || 'N/A'}</span>
            </div>
          ))}
        </div>
      </div>
      <div className="settings-danger-zone">
        <h3 className="settings-danger-title">Session</h3>
        <p className="settings-danger-desc">Sign out of your current session.</p>
        {!confirm
          ? <button className="settings-logout-btn" onClick={() => setConfirm(true)}>Sign Out</button>
          : (
            <div className="settings-logout-confirm">
              <span>Are you sure?</span>
              <div className="settings-logout-actions">
                <button className="settings-logout-btn danger"  onClick={onLogout}>Yes, Sign Out</button>
                <button className="settings-logout-btn cancel"  onClick={() => setConfirm(false)}>Cancel</button>
              </div>
            </div>
          )}
      </div>
    </div>
  )
}

/* ── Placeholder Tab ─────────────────────────────────────────────────────── */
function PlaceholderTab({ title, icon, text }) {
  return (
    <div className="settings-placeholder">
      <span className="settings-placeholder-icon">{icon}</span>
      <h2 className="settings-section-title">{title}</h2>
      <p className="settings-placeholder-text">{text}</p>
      <span className="settings-placeholder-badge">Coming Soon</span>
    </div>
  )
}

/* ── Integrations Tab ────────────────────────────────────────────────────── */
function IntegrationsTab({ authToken }) {
  // ── State ──────────────────────────────────────────────────────────────
  const [status, setStatus]               = useState(null)   // null = loading
  const [statusErr, setStatusErr]         = useState(null)

  const [pat, setPat]                     = useState('')
  const [patVisible, setPatVisible]       = useState(false)
  const [includePrivate, setIncludePrivate] = useState(true)

  const [connecting, setConnecting]       = useState(false)
  const [connectErr, setConnectErr]       = useState(null)
  const [connectResult, setConnectResult] = useState(null)

  const [disconnecting, setDisconnecting] = useState(false)
  const [disconnectConfirm, setDisconnectConfirm] = useState(false)
  const [disconnectDone, setDisconnectDone]       = useState(null)

  // ── Load current status on mount ───────────────────────────────────────
  useEffect(() => {
    let alive = true
    getGitHubStatus(authToken)
      .then(d  => { if (alive) setStatus(d) })
      .catch(e => { if (alive) setStatusErr(e.message) })
    return () => { alive = false }
  }, [authToken])

  // ── Handlers ───────────────────────────────────────────────────────────
  const handleConnect = async () => {
    if (!pat.trim()) return
    setConnecting(true)
    setConnectErr(null)
    setConnectResult(null)
    try {
      const data = await connectGitHub(authToken, pat.trim(), includePrivate)
      setConnectResult(data)
      // Refresh status
      const fresh = await getGitHubStatus(authToken).catch(() => null)
      if (fresh) setStatus(fresh)
    } catch (err) {
      setConnectErr(err.message || 'Connection failed. Check your token and try again.')
    } finally {
      setConnecting(false)
    }
  }

  const handleDisconnect = async () => {
    setDisconnecting(true)
    setDisconnectConfirm(false)
    try {
      const data = await disconnectGitHub(authToken)
      setDisconnectDone(data)
      setStatus({ connected: false, repo_count: 0, repos: [] })
      setConnectResult(null)
    } catch (err) {
      setConnectErr(err.message || 'Disconnect failed. Please try again.')
    } finally {
      setDisconnecting(false)
    }
  }

  // ── Render ─────────────────────────────────────────────────────────────
  const isConnected = status?.connected === true

  return (
    <div className="settings-integrations">
      <h2 className="settings-section-title">Integrations</h2>
      <p className="settings-integrations-desc">
        Connect your GitHub account to automatically discover repositories and start scanning.
        All data is removed instantly when you disconnect.
      </p>

      {/* ── GitHub Card ────────────────────────────────────────────────── */}
      <div className={`integration-platform-card ${isConnected ? 'connected' : ''}`}>
        {/* Header */}
        <div className="integration-card-header">
          <div className="integration-platform-logo">
            <svg width="28" height="28" viewBox="0 0 24 24" fill="currentColor">
              <path d="M12 0c-6.626 0-12 5.373-12 12 0 5.302 3.438 9.8 8.207 11.387.599.111.793-.261.793-.577v-2.234c-3.338.726-4.033-1.416-4.033-1.416-.546-1.387-1.333-1.756-1.333-1.756-1.089-.745.083-.729.083-.729 1.205.084 1.839 1.237 1.839 1.237 1.07 1.834 2.807 1.304 3.492.997.107-.775.418-1.305.762-1.604-2.665-.305-5.467-1.334-5.467-5.931 0-1.311.469-2.381 1.236-3.221-.124-.303-.535-1.524.117-3.176 0 0 1.008-.322 3.301 1.23.957-.266 1.983-.399 3.003-.404 1.02.005 2.047.138 3.006.404 2.291-1.552 3.297-1.23 3.297-1.23.653 1.653.242 2.874.118 3.176.77.84 1.235 1.911 1.235 3.221 0 4.609-2.807 5.624-5.479 5.921.43.372.823 1.102.823 2.222v3.293c0 .319.192.694.801.576 4.765-1.589 8.199-6.086 8.199-11.386 0-6.627-5.373-12-12-12z"/>
            </svg>
          </div>
          <div className="integration-platform-info">
            <span className="integration-platform-name">GitHub</span>
            <span className={`integration-status-pill ${isConnected ? 'connected' : 'disconnected'}`}>
              {status === null ? '…' : isConnected ? `✓ Connected · ${status.repo_count} repos` : 'Not connected'}
            </span>
          </div>
        </div>

        {/* ── CONNECTED STATE ─────────────────────────────────────────── */}
        {isConnected && (
          <div className="integration-connected-body">
            <div className="integration-repo-grid">
              {(status.repos || []).slice(0, 6).map(r => (
                <div key={r.id} className="integration-repo-chip">
                  <span className="repo-chip-dot" />
                  {r.name}
                </div>
              ))}
              {(status.repos || []).length > 6 && (
                <div className="integration-repo-chip muted">
                  +{status.repos.length - 6} more
                </div>
              )}
            </div>

            <div className="integration-token-refresh">
              <h3 className="integration-step-title">Refresh GitHub PAT</h3>
              <p className="integration-step-desc">
                Paste a new GitHub Personal Access Token to update access for your existing connected repositories.
                This also enables Haiku token reuse for exploit analysis.
              </p>
              <div className="integration-pat-row">
                <input
                  id="github-pat-input"
                  type={patVisible ? 'text' : 'password'}
                  className={`integration-input ${connectErr ? 'has-error' : ''}`}
                  placeholder="ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
                  value={pat}
                  onChange={e => { setPat(e.target.value); setConnectErr(null) }}
                  onKeyDown={e => e.key === 'Enter' && !connecting && pat.trim() && handleConnect()}
                  autoComplete="off"
                />
                <button
                  className="pat-toggle-btn"
                  onClick={() => setPatVisible(v => !v)}
                  title={patVisible ? 'Hide token' : 'Show token'}
                >
                  {patVisible ? '🙈' : '👁️'}
                </button>
              </div>
              {connectErr && <div className="integration-error-msg">⚠️ {connectErr}</div>}
              <button
                className="integration-connect-btn"
                onClick={handleConnect}
                disabled={connecting || !pat.trim()}
              >
                {connecting ? 'Updating token…' : 'Update GitHub PAT'}
              </button>
            </div>

            {/* Disconnect */}
            {!disconnectConfirm ? (
              <button
                className="integration-disconnect-btn"
                onClick={() => setDisconnectConfirm(true)}
                disabled={disconnecting}
              >
                {disconnecting ? 'Disconnecting…' : '🔌 Disconnect & Flush All Data'}
              </button>
            ) : (
              <div className="integration-disconnect-confirm">
                <div className="disconnect-confirm-icon">⚠️</div>
                <p className="disconnect-confirm-msg">
                  This will <strong>permanently delete</strong> all repos, scans, and findings from
                  this GitHub integration. No history will remain anywhere. This cannot be undone.
                </p>
                <div className="disconnect-confirm-actions">
                  <button className="disconnect-confirm-yes" onClick={handleDisconnect}>
                    Yes, delete everything
                  </button>
                  <button className="disconnect-confirm-cancel" onClick={() => setDisconnectConfirm(false)}>
                    Cancel
                  </button>
                </div>
              </div>
            )}

            {disconnectDone && (
              <div className="integration-success-banner">
                ✅ Disconnected — {disconnectDone.removed?.findings ?? 0} findings,{' '}
                {disconnectDone.removed?.scans ?? 0} scans, and{' '}
                {disconnectDone.removed?.repos ?? 0} repos removed.
              </div>
            )}
          </div>
        )}

        {/* ── DISCONNECTED / CONNECT FORM ─────────────────────────────── */}
        {!isConnected && (
          <div className="integration-form">
            {/* Step 1 */}
            <div className="integration-step">
              <div className="integration-step-num">1</div>
              <div className="integration-step-body">
                <div className="integration-step-title">Generate a Personal Access Token</div>
                <p className="integration-step-desc">
                  Go to{' '}
                  <a href="https://github.com/settings/tokens/new" target="_blank" rel="noopener noreferrer">
                    github.com → Settings → Developer settings → Personal access tokens
                  </a>{' '}
                  and create a token with scopes: <code>repo</code>, <code>read:org</code>.
                </p>
              </div>
            </div>

            {/* Step 2 */}
            <div className="integration-step">
              <div className="integration-step-num">2</div>
              <div className="integration-step-body">
                <div className="integration-step-title">Paste your token</div>
                <div className="integration-pat-row">
                  <input
                    id="github-pat-input"
                    type={patVisible ? 'text' : 'password'}
                    className={`integration-input ${connectErr ? 'has-error' : ''}`}
                    placeholder="ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
                    value={pat}
                    onChange={e => { setPat(e.target.value); setConnectErr(null) }}
                    onKeyDown={e => e.key === 'Enter' && !connecting && pat.trim() && handleConnect()}
                    autoComplete="off"
                  />
                  <button
                    className="pat-toggle-btn"
                    onClick={() => setPatVisible(v => !v)}
                    title={patVisible ? 'Hide token' : 'Show token'}
                  >
                    {patVisible ? '🙈' : '👁️'}
                  </button>
                </div>
                {connectErr && <div className="integration-error-msg">⚠️ {connectErr}</div>}

                <label className="integration-checkbox-label">
                  <input type="checkbox" checked={includePrivate} onChange={e => setIncludePrivate(e.target.checked)} />
                  Include private repositories
                </label>
              </div>
            </div>

            {/* Step 3 */}
            <div className="integration-step">
              <div className="integration-step-num">3</div>
              <div className="integration-step-body">
                <div className="integration-step-title">Connect & scan</div>
                <p className="integration-step-desc">
                  OWASPGuard will discover all your repositories and automatically start scanning them.
                </p>
                <button
                  id="github-connect-btn"
                  className="integration-connect-btn"
                  onClick={handleConnect}
                  disabled={connecting || !pat.trim()}
                >
                  {connecting
                    ? <><span className="btn-spinner" /> Connecting…</>
                    : '🚀 Connect GitHub'}
                </button>
              </div>
            </div>
          </div>
        )}

        {/* ── SUCCESS RESULT ──────────────────────────────────────────── */}
        {connectResult && (
          <div className="integration-result-banner">
            <div className="result-banner-top">
              <span className="result-banner-icon">✅</span>
              <span className="result-banner-msg">
                Connected! Discovered <strong>{connectResult.total_discovered}</strong> repos —{' '}
                <strong>{connectResult.registered}</strong> newly registered
                {connectResult.scan_triggered && ', scanning started in background'}.
              </span>
            </div>
            <div className="result-repo-list">
              {(connectResult.repos || []).slice(0, 8).map((r, i) => (
                <div key={i} className="result-repo-row">
                  <span className="result-repo-name">{r.name}</span>
                  <div className="result-repo-badges">
                    {r.private && <span className="badge-private">Private</span>}
                    {r.language && <span className="badge-lang">{r.language}</span>}
                    <span className={`badge-status ${r.status}`}>
                      {r.status === 'registered' ? 'New ✓' : 'Exists'}
                    </span>
                  </div>
                </div>
              ))}
              {connectResult.repos?.length > 8 && (
                <div className="result-repo-more">+{connectResult.repos.length - 8} more repositories</div>
              )}
            </div>
          </div>
        )}
      </div>

      {/* GitLab — coming soon */}
      <div className="integration-platform-card coming-soon">
        <div className="integration-card-header">
          <div className="integration-platform-logo gitlab">
            <svg width="28" height="28" viewBox="0 0 24 24" fill="currentColor">
              <path d="M22.65 14.39L12 22.13 1.35 14.39a.84.84 0 0 1-.3-.94l1.22-3.78 2.44-7.51A.42.42 0 0 1 4.82 2a.43.43 0 0 1 .58 0 .42.42 0 0 1 .11.18l2.44 7.49h8.1l2.44-7.51a.42.42 0 0 1 .11-.18.43.43 0 0 1 .58 0 .42.42 0 0 1 .11.18l2.44 7.51 1.22 3.78a.84.84 0 0 1-.3.94z"/>
            </svg>
          </div>
          <div className="integration-platform-info">
            <span className="integration-platform-name">GitLab</span>
            <span className="integration-status-pill coming-soon-pill">Coming Soon</span>
          </div>
        </div>
      </div>
    </div>
  )
}
