import { createContext, useContext, useState, useEffect, useCallback } from 'react'
import { getApiBase } from '../api'

const AuthContext = createContext(null)

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null)
  const [token, setToken] = useState(() => localStorage.getItem('owaspguard_token'))
  const [loading, setLoading] = useState(true)

  useEffect(() => {
    if (!token) {
      setLoading(false)
      return
    }
    // Validate token on mount
    fetch(`${getApiBase()}/auth/me`, {
      headers: { Authorization: `Bearer ${token}` },
    })
      .then((r) => {
        if (!r.ok) throw new Error('Invalid token')
        return r.json()
      })
      .then((data) => {
        setUser(data)
        setLoading(false)
      })
      .catch(() => {
        localStorage.removeItem('owaspguard_token')
        setToken(null)
        setUser(null)
        setLoading(false)
      })
  }, [token])

  const login = useCallback(async (email, password) => {
    const base = getApiBase()
    const res = await fetch(`${base}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, password }),
    })
    const data = await res.json().catch(() => ({}))
    if (!res.ok) throw new Error(data.detail || 'Login failed')
    localStorage.setItem('owaspguard_token', data.access_token)
    // Set both atomically to trigger single re-render
    setUser({ id: data.user_id, username: data.username, role: data.role })
    setToken(data.access_token)
    return data
  }, [])

  const signup = useCallback(async (username, email, password) => {
    const base = getApiBase()
    const res = await fetch(`${base}/auth/signup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, email, password }),
    })
    const data = await res.json().catch(() => ({}))
    if (!res.ok) throw new Error(data.detail || 'Signup failed')
    localStorage.setItem('owaspguard_token', data.access_token)
    // Set both atomically to trigger single re-render → redirect to dashboard
    setUser({ id: data.user_id, username: data.username, role: data.role })
    setToken(data.access_token)
    return data
  }, [])

  const logout = useCallback(() => {
    localStorage.removeItem('owaspguard_token')
    setToken(null)
    setUser(null)
  }, [])

  return (
    <AuthContext.Provider value={{ user, token, loading, login, signup, logout }}>
      {children}
    </AuthContext.Provider>
  )
}

export function useAuth() {
  const ctx = useContext(AuthContext)
  if (!ctx) throw new Error('useAuth must be inside AuthProvider')
  return ctx
}
