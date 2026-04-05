import { useState, useEffect, useCallback } from 'react'
import { getApiBase } from '../api'
import { useAuth } from './AuthContext'

const ROLE_COLORS = {
  ADMIN: { bg: 'rgba(229,62,62,0.15)', color: '#feb2b2', label: 'Admin' },
  DEVELOPER: { bg: 'rgba(49,130,206,0.15)', color: '#90cdf4', label: 'Developer' },
  VIEWER: { bg: 'rgba(113,128,150,0.15)', color: '#a0aec0', label: 'Viewer' },
}

/* ── SVG Icons ── */
const UsersIcon = () => (
  <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
    <path d="M17 21v-2a4 4 0 00-4-4H5a4 4 0 00-4 4v2"/><circle cx="9" cy="7" r="4"/>
    <path d="M23 21v-2a4 4 0 00-3-3.87"/><path d="M16 3.13a4 4 0 010 7.75"/>
  </svg>
)
const FolderIcon = () => (
  <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
    <path d="M22 19a2 2 0 01-2 2H4a2 2 0 01-2-2V5a2 2 0 012-2h5l2 3h9a2 2 0 012 2z"/>
  </svg>
)
const ShieldIcon = () => (
  <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
    <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
  </svg>
)
const CloseIcon = () => (
  <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
    <line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/>
  </svg>
)

export function MemberManagement() {
  const { token } = useAuth()
  const [users, setUsers] = useState([])
  const [repos, setRepos] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(null)
  const [success, setSuccess] = useState(null)

  // Project assignment modal state
  const [assignUser, setAssignUser] = useState(null)
  const [assignRepoIds, setAssignRepoIds] = useState([])
  const [assignSaving, setAssignSaving] = useState(false)

  const fetchUsers = useCallback(async () => {
    setLoading(true)
    try {
      const res = await fetch(`${getApiBase()}/admin/users`, {
        headers: { Authorization: `Bearer ${token}` },
      })
      if (!res.ok) throw new Error(`Error ${res.status}`)
      const data = await res.json()
      setUsers(data)
    } catch (err) {
      setError(err.message)
    } finally {
      setLoading(false)
    }
  }, [token])

  const fetchRepos = useCallback(async () => {
    try {
      const res = await fetch(`${getApiBase()}/repos`, {
        headers: { Authorization: `Bearer ${token}` },
      })
      if (!res.ok) return
      const data = await res.json()
      setRepos(Array.isArray(data) ? data : [])
    } catch { /* ignore */ }
  }, [token])

  useEffect(() => { fetchUsers(); fetchRepos() }, [fetchUsers, fetchRepos])

  const changeRole = async (userId, newRole) => {
    setError(null); setSuccess(null)
    try {
      const res = await fetch(`${getApiBase()}/admin/users/${userId}/role`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
        body: JSON.stringify({ role: newRole }),
      })
      if (!res.ok) {
        const d = await res.json().catch(() => ({}))
        throw new Error(d.detail || 'Failed to update role')
      }
      setSuccess('Role updated successfully')
      fetchUsers()
      setTimeout(() => setSuccess(null), 3000)
    } catch (err) { setError(err.message) }
  }

  const deleteUser = async (userId, username) => {
    if (!window.confirm(`Delete user "${username}"? This cannot be undone.`)) return
    setError(null)
    try {
      const res = await fetch(`${getApiBase()}/admin/users/${userId}`, {
        method: 'DELETE',
        headers: { Authorization: `Bearer ${token}` },
      })
      if (!res.ok) {
        const d = await res.json().catch(() => ({}))
        throw new Error(d.detail || 'Failed to delete')
      }
      setSuccess(`User "${username}" deleted`)
      fetchUsers()
      setTimeout(() => setSuccess(null), 3000)
    } catch (err) { setError(err.message) }
  }

  /* ── Project Assignment ── */
  const openAssignModal = (user) => {
    setAssignUser(user)
    setAssignRepoIds(user.assigned_repo_ids || [])
  }

  const toggleRepo = (repoId) => {
    setAssignRepoIds(prev =>
      prev.includes(repoId) ? prev.filter(id => id !== repoId) : [...prev, repoId]
    )
  }

  const saveAssignments = async () => {
    if (!assignUser) return
    setAssignSaving(true)
    setError(null)
    try {
      const res = await fetch(`${getApiBase()}/admin/users/${assignUser.id}/repos`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
        body: JSON.stringify({ repo_ids: assignRepoIds }),
      })
      if (!res.ok) {
        const d = await res.json().catch(() => ({}))
        throw new Error(d.detail || 'Failed to assign')
      }
      setSuccess(`Projects updated for ${assignUser.username}`)
      setAssignUser(null)
      fetchUsers()
      setTimeout(() => setSuccess(null), 3000)
    } catch (err) { setError(err.message) }
    finally { setAssignSaving(false) }
  }

  return (
    <div className="mm-page">
      <div className="mm-header">
        <div style={{ display: 'flex', alignItems: 'center', gap: 12 }}>
          <span style={{ color: '#90cdf4', display: 'flex' }}><UsersIcon /></span>
          <div>
            <h1>Member Management</h1>
            <p className="mm-subtitle">Manage user roles and project access</p>
          </div>
        </div>
      </div>

      {error && <div className="mm-banner mm-banner-error">{error}</div>}
      {success && <div className="mm-banner mm-banner-success">{success}</div>}

      {loading ? (
        <div className="vm-loading"><div className="spinner" /><p>Loading users…</p></div>
      ) : (
        <div className="mm-table-wrap">
          <table className="mm-table">
            <thead>
              <tr>
                <th>User</th>
                <th>Email</th>
                <th>Role</th>
                <th>Change Role</th>
                <th>Projects</th>
                <th>Joined</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {users.map(u => {
                const rc = ROLE_COLORS[u.role] || ROLE_COLORS.VIEWER
                return (
                  <tr key={u.id}>
                    <td>
                      <div className="mm-user-cell">
                        <span className="mm-avatar" style={{ background: `linear-gradient(135deg, ${rc.color}, ${rc.bg})` }}>
                          {u.username?.[0]?.toUpperCase() || '?'}
                        </span>
                        <span className="mm-username">{u.username}</span>
                      </div>
                    </td>
                    <td className="mm-email">{u.email}</td>
                    <td>
                      <span className="mm-role-badge" style={{ background: rc.bg, color: rc.color }}>
                        <ShieldIcon /> {rc.label}
                      </span>
                    </td>
                    <td>
                      <select
                        className="mm-role-select"
                        value={u.role}
                        onChange={(e) => changeRole(u.id, e.target.value)}
                      >
                        <option value="VIEWER">Viewer</option>
                        <option value="DEVELOPER">Developer</option>
                        <option value="ADMIN">Admin</option>
                      </select>
                    </td>
                    <td>
                      <button
                        className="mm-assign-btn"
                        onClick={() => openAssignModal(u)}
                        title="Manage project access"
                      >
                        <FolderIcon />
                        <span>{u.assigned_repo_count || 0}</span>
                      </button>
                    </td>
                    <td className="mm-date">
                      {u.created_at ? new Date(u.created_at).toLocaleDateString() : 'N/A'}
                    </td>
                    <td>
                      <button
                        className="mm-delete-btn"
                        onClick={() => deleteUser(u.id, u.username)}
                        title="Delete user"
                      >
                        ×
                      </button>
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
          {users.length === 0 && <p className="vd-empty">No users found.</p>}
        </div>
      )}

      {/* ── Project Assignment Modal ── */}
      {assignUser && (
        <div className="mm-modal-overlay" onClick={() => setAssignUser(null)}>
          <div className="mm-modal" onClick={e => e.stopPropagation()}>
            <div className="mm-modal-header">
              <div>
                <h2>Assign Projects</h2>
                <p className="mm-modal-sub" style={{ margin: '4px 0 0', color: '#a0aec0', fontSize: '0.85rem' }}>
                  Select projects for <strong>{assignUser.username}</strong> ({ROLE_COLORS[assignUser.role]?.label || assignUser.role})
                </p>
              </div>
              <button className="mm-modal-close" onClick={() => setAssignUser(null)}>
                <CloseIcon />
              </button>
            </div>

            <div className="mm-modal-body">
              {repos.length === 0 ? (
                <p className="mm-modal-empty">No repositories found. Add a repo first.</p>
              ) : (
                <div className="mm-repo-list">
                  {repos.map(r => {
                    const checked = assignRepoIds.includes(r.id)
                    return (
                      <label key={r.id} className={`mm-repo-item ${checked ? 'mm-repo-checked' : ''}`}>
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={() => toggleRepo(r.id)}
                        />
                        <div className="mm-repo-info">
                          <span className="mm-repo-name">{r.name}</span>
                          <span className="mm-repo-meta">{r.scan_count || 0} scans · {r.finding_count || 0} findings</span>
                        </div>
                      </label>
                    )
                  })}
                </div>
              )}
            </div>

            <div className="mm-modal-footer">
              <span className="mm-modal-count">{assignRepoIds.length} project{assignRepoIds.length !== 1 ? 's' : ''} selected</span>
              <div style={{ display: 'flex', gap: 10 }}>
                <button className="mm-modal-cancel" onClick={() => setAssignUser(null)}>Cancel</button>
                <button
                  className="mm-modal-save"
                  onClick={saveAssignments}
                  disabled={assignSaving}
                >
                  {assignSaving ? 'Saving…' : 'Save Assignments'}
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
