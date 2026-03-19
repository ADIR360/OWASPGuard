import { useState, useEffect, useCallback } from 'react'
import { getApiBase } from '../api'
import { useAuth } from './AuthContext'

const ROLE_COLORS = {
  ADMIN: { bg: 'rgba(229,62,62,0.2)', color: '#feb2b2' },
  DEVELOPER: { bg: 'rgba(49,130,206,0.2)', color: '#90cdf4' },
  VIEWER: { bg: 'rgba(113,128,150,0.2)', color: '#a0aec0' },
}

export function MemberManagement() {
  const { token } = useAuth()
  const [users, setUsers] = useState([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState(null)
  const [success, setSuccess] = useState(null)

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

  useEffect(() => { fetchUsers() }, [fetchUsers])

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
      setSuccess(`Role updated successfully`)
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

  return (
    <div className="mm-page">
      <div className="mm-header">
        <h1>👥 Member Management</h1>
        <p className="mm-subtitle">Manage user roles and access permissions</p>
      </div>

      {error && <div className="error-banner">{error}</div>}
      {success && <div className="success-banner">{success}</div>}

      {loading ? (
        <div className="vm-loading"><div className="spinner" /><p>Loading users…</p></div>
      ) : (
        <div className="mm-table-wrap">
          <table className="mm-table">
            <thead>
              <tr>
                <th>User</th>
                <th>Email</th>
                <th>Current Role</th>
                <th>Change Role</th>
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
                        <span className="mm-avatar">{u.username?.[0]?.toUpperCase() || '?'}</span>
                        <span className="mm-username">{u.username}</span>
                      </div>
                    </td>
                    <td className="mm-email">{u.email}</td>
                    <td>
                      <span className="badge" style={{ background: rc.bg, color: rc.color }}>{u.role}</span>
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
                    <td className="mm-date">
                      {u.created_at ? new Date(u.created_at).toLocaleDateString() : 'N/A'}
                    </td>
                    <td>
                      <button
                        className="mm-delete-btn"
                        onClick={() => deleteUser(u.id, u.username)}
                        title="Delete user"
                      >
                        🗑️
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
    </div>
  )
}
