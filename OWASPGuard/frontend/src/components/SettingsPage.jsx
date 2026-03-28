import { useState } from 'react'
import { useAuth } from './AuthContext'
import { connectGitHub } from '../api'

const TABS = [
  { key: 'profile', label: 'Profile', icon: '' },
  { key: 'apikeys', label: 'API Keys', icon: '' },
  { key: 'notifications', label: 'Notifications', icon: '' },
  { key: 'team', label: 'Team Access', icon: '' },
  { key: 'integrations', label: 'Integrations', icon: '' },
]

const MOCK_API_KEYS = [
  { name: 'Production Scan Key', key: 'sk_live_...xxxx', created: '2023-01-15', lastUsed: '2 minutes ago' },
  { name: 'CI/CD Pipeline Key', key: 'sk_test_...yyyy', created: '2023-06-20', lastUsed: 'Yesterday' },
  { name: 'AI Analysis Key', key: 'sk_ai_...zzzz', created: '2023-10-01', lastUsed: 'Last Week' },
]

export function SettingsPage() {
  const { user, token, logout } = useAuth()
  const [activeTab, setActiveTab] = useState('profile')
  const [logoutConfirm, setLogoutConfirm] = useState(false)

  const handleLogout = () => {
    logout()
  }

  return (
    <div className="settings-page">
      <div className="settings-header">
        <h1 className="settings-title">Settings</h1>
        <p className="settings-subtitle">Manage your account, API keys, and platform preferences</p>
      </div>

      <div className="settings-body">
        {/* Left Tab Nav */}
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

        {/* Right Content */}
        <div className="settings-content">
          {activeTab === 'profile' && (
            <ProfileTab user={user} onLogout={handleLogout} logoutConfirm={logoutConfirm} setLogoutConfirm={setLogoutConfirm} />
          )}
          {activeTab === 'apikeys' && <PlaceholderTab title="API Keys" icon="" text="Manage your API keys for programmatic access to OWASPGuard scanning and reporting. Generate keys for CI/CD pipelines and automation." />}
          {activeTab === 'notifications' && <PlaceholderTab title="Notifications" icon="" text="Configure email and in-app notification preferences for scan results, vulnerability alerts, and team activity." />}
          {activeTab === 'team' && <PlaceholderTab title="Team Access" icon="" text="Manage team members, roles, and permissions. Invite new members to collaborate on security assessments." />}
          {activeTab === 'integrations' && <IntegrationsTab authToken={token} />}
        </div>
      </div>
    </div>
  )
}

function ProfileTab({ user, onLogout, logoutConfirm, setLogoutConfirm }) {
  return (
    <div className="settings-profile">
      <h2 className="settings-section-title">Profile Information</h2>

      <div className="settings-profile-card">
        <div className="settings-profile-avatar">
          {user?.username?.[0]?.toUpperCase() || '?'}
        </div>
        <div className="settings-profile-info">
          <div className="settings-info-row">
            <span className="settings-info-label">Username</span>
            <span className="settings-info-value">{user?.username || 'N/A'}</span>
          </div>
          <div className="settings-info-row">
            <span className="settings-info-label">Email</span>
            <span className="settings-info-value">{user?.email || 'N/A'}</span>
          </div>
          <div className="settings-info-row">
            <span className="settings-info-label">Role</span>
            <span className={`settings-role-badge role-${(user?.role || '').toLowerCase()}`}>
              {user?.role || 'N/A'}
            </span>
          </div>
          <div className="settings-info-row">
            <span className="settings-info-label">Member Since</span>
            <span className="settings-info-value">
              {user?.created_at ? new Date(user.created_at).toLocaleDateString() : 'N/A'}
            </span>
          </div>
        </div>
      </div>

      <div className="settings-danger-zone">
        <h3 className="settings-danger-title">Session</h3>
        <p className="settings-danger-desc">Sign out of your current session. You'll need to log in again to access the platform.</p>
        {!logoutConfirm ? (
          <button className="settings-logout-btn" onClick={() => setLogoutConfirm(true)}>
            Sign Out
          </button>
        ) : (
          <div className="settings-logout-confirm">
            <span>Are you sure you want to sign out?</span>
            <div className="settings-logout-actions">
              <button className="settings-logout-btn danger" onClick={onLogout}>Yes, Sign Out</button>
              <button className="settings-logout-btn cancel" onClick={() => setLogoutConfirm(false)}>Cancel</button>
            </div>
          </div>
        )}
      </div>
    </div>
  )
}

function ApiKeysTab() {
  return (
    <div className="settings-apikeys">
      <div className="settings-apikeys-header">
        <h2 className="settings-section-title">API Keys</h2>
        <button className="settings-generate-btn">+ Generate New Key</button>
      </div>
      <p className="settings-apikeys-desc">Manage your API keys for programmatic access to OWASPGuard scanning and reporting.</p>

      <div className="settings-apikeys-table-wrap">
        <table className="settings-apikeys-table">
          <thead>
            <tr>
              <th>Key Name</th>
              <th>Key</th>
              <th>Created Date</th>
              <th>Last Used</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            {MOCK_API_KEYS.map((k, i) => (
              <tr key={i}>
                <td className="apikey-name">{k.name}</td>
                <td><code className="apikey-value">{k.key}</code></td>
                <td className="apikey-date">{k.created}</td>
                <td className="apikey-date">{k.lastUsed}</td>
                <td>
                  <button className="apikey-copy-btn" title="Copy">Copy</button>
                  <button className="apikey-revoke-btn">Revoke</button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  )
}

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


/* ── GitHub Integrations Tab ─────────────────────────────────────── */

function IntegrationsTab({ authToken }) {
  const [pat, setPat] = useState('')
  const [includePrivate, setIncludePrivate] = useState(true)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState(null)
  const [result, setResult] = useState(null)

  const handleConnect = async () => {
    if (!pat.trim()) return
    setLoading(true)
    setError(null)
    try {
      const data = await connectGitHub(authToken, pat.trim(), includePrivate)
      setResult(data)
    } catch (err) {
      setError(err.message)
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="settings-integrations">
      <h2 className="settings-section-title">GitHub Integration</h2>
      <p className="settings-integrations-desc">
        Connect your GitHub account to automatically discover and scan all repositories.
        Scans run every 8 hours, and on every PR, push, or merge via webhooks.
      </p>

      {/* Connection Form */}
      <div className="settings-integration-card">
        <div className="integration-card-header">
          <svg width="24" height="24" viewBox="0 0 24 24" fill="currentColor"><path d="M12 0c-6.626 0-12 5.373-12 12 0 5.302 3.438 9.8 8.207 11.387.599.111.793-.261.793-.577v-2.234c-3.338.726-4.033-1.416-4.033-1.416-.546-1.387-1.333-1.756-1.333-1.756-1.089-.745.083-.729.083-.729 1.205.084 1.839 1.237 1.839 1.237 1.07 1.834 2.807 1.304 3.492.997.107-.775.418-1.305.762-1.604-2.665-.305-5.467-1.334-5.467-5.931 0-1.311.469-2.381 1.236-3.221-.124-.303-.535-1.524.117-3.176 0 0 1.008-.322 3.301 1.23.957-.266 1.983-.399 3.003-.404 1.02.005 2.047.138 3.006.404 2.291-1.552 3.297-1.23 3.297-1.23.653 1.653.242 2.874.118 3.176.77.84 1.235 1.911 1.235 3.221 0 4.609-2.807 5.624-5.479 5.921.43.372.823 1.102.823 2.222v3.293c0 .319.192.694.801.576 4.765-1.589 8.199-6.086 8.199-11.386 0-6.627-5.373-12-12-12z"/></svg>
          <span className="integration-card-title">Connect GitHub Account</span>
        </div>

        <div className="integration-form">
          <div className="integration-input-group">
            <label className="integration-label">Personal Access Token (PAT)</label>
            <input
              type="password"
              className="integration-input"
              placeholder="ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
              value={pat}
              onChange={e => setPat(e.target.value)}
            />
            <span className="integration-hint">
              Generate a token at GitHub {'>'} Settings {'>'} Developer settings {'>'} Personal access tokens.
              Required scopes: <code>repo</code>, <code>admin:repo_hook</code>
            </span>
          </div>

          <div className="integration-checkbox-group">
            <label className="integration-checkbox-label">
              <input
                type="checkbox"
                checked={includePrivate}
                onChange={e => setIncludePrivate(e.target.checked)}
              />
              Include private repositories
            </label>
          </div>

          <button
            className="integration-connect-btn"
            onClick={handleConnect}
            disabled={loading || !pat.trim()}
          >
            {loading ? 'Connecting...' : 'Connect Account'}
          </button>
        </div>

        {error && <div className="integration-error">{error}</div>}
      </div>

      {/* Results */}
      {result && (
        <div className="settings-integration-card results">
          <div className="integration-card-header">
            <span className="integration-card-title">
              Discovered {result.total_discovered} repositories
            </span>
            <span className="integration-stat">
              {result.registered} new &middot; {result.skipped} existing
            </span>
          </div>

          <div className="integration-repos-list">
            {(result.repos || []).map((r, i) => (
              <div key={i} className="integration-repo-row">
                <div className="integration-repo-info">
                  <span className="integration-repo-name">{r.name}</span>
                  {r.private && <span className="integration-badge private">Private</span>}
                  {r.language && <span className="integration-badge lang">{r.language}</span>}
                </div>
                <span className={`integration-badge ${r.status === 'registered' ? 'registered' : 'existing'}`}>
                  {r.status === 'registered' ? 'Registered' : 'Already exists'}
                </span>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Webhook Instructions */}
      <div className="settings-integration-card webhook-info">
        <div className="integration-card-header">
          <span className="integration-card-title">Webhook Configuration</span>
        </div>
        <p className="integration-webhook-desc">
          To enable automatic scanning on PRs, pushes, and merges, configure a webhook on each repository:
        </p>
        <div className="integration-webhook-steps">
          <div className="webhook-step">
            <span className="webhook-step-num">1</span>
            <span>Go to your repo's <strong>Settings {'>'} Webhooks {'>'} Add webhook</strong></span>
          </div>
          <div className="webhook-step">
            <span className="webhook-step-num">2</span>
            <span>Set Payload URL to: <code>{window.location.origin}/api/webhooks/github</code></span>
          </div>
          <div className="webhook-step">
            <span className="webhook-step-num">3</span>
            <span>Content type: <code>application/json</code></span>
          </div>
          <div className="webhook-step">
            <span className="webhook-step-num">4</span>
            <span>Select events: <strong>Pushes</strong>, <strong>Pull requests</strong></span>
          </div>
        </div>
      </div>
    </div>
  )
}
