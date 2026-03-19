import { useState } from 'react'
import { useAuth } from './AuthContext'

const TABS = [
  { key: 'profile', label: 'Profile', icon: '👤' },
  { key: 'apikeys', label: 'API Keys', icon: '🔑' },
  { key: 'notifications', label: 'Notifications', icon: '🔔' },
  { key: 'team', label: 'Team Access', icon: '👥' },
  { key: 'integrations', label: 'Integrations', icon: '🔗' },
]

const MOCK_API_KEYS = [
  { name: 'Production Scan Key', key: 'sk_live_...xxxx', created: '2023-01-15', lastUsed: '2 minutes ago' },
  { name: 'CI/CD Pipeline Key', key: 'sk_test_...yyyy', created: '2023-06-20', lastUsed: 'Yesterday' },
  { name: 'AI Analysis Key', key: 'sk_ai_...zzzz', created: '2023-10-01', lastUsed: 'Last Week' },
]

export function SettingsPage() {
  const { user, logout } = useAuth()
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
          {activeTab === 'apikeys' && <PlaceholderTab title="API Keys" icon="🔑" text="Manage your API keys for programmatic access to OWASPGuard scanning and reporting. Generate keys for CI/CD pipelines and automation." />}
          {activeTab === 'notifications' && <PlaceholderTab title="Notifications" icon="🔔" text="Configure email and in-app notification preferences for scan results, vulnerability alerts, and team activity." />}
          {activeTab === 'team' && <PlaceholderTab title="Team Access" icon="👥" text="Manage team members, roles, and permissions. Invite new members to collaborate on security assessments." />}
          {activeTab === 'integrations' && <PlaceholderTab title="Integrations" icon="🔗" text="Connect OWASPGuard with your CI/CD pipelines, issue trackers, and communication tools." />}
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
            🚪 Sign Out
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
                  <button className="apikey-copy-btn" title="Copy">📋</button>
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
