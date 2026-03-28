import { useState } from 'react'
import { useAuth } from './AuthContext'

export function LoginPage() {
  const { login, signup } = useAuth()
  const [isSignup, setIsSignup] = useState(false)
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [username, setUsername] = useState('')
  const [error, setError] = useState(null)
  const [loading, setLoading] = useState(false)

  const handleSubmit = async (e) => {
    e.preventDefault()
    setError(null)
    setLoading(true)
    try {
      if (isSignup) {
        await signup(username, email, password)
      } else {
        await login(email, password)
      }
      // auth context sets user+token → App re-renders to dashboard
    } catch (err) {
      setError(err.message || 'Authentication failed')
    } finally {
      setLoading(false)
    }
  }

  return (
    <div className="login-page">
      <div className="login-card">
        <div className="login-header">
          <span className="login-logo">
            <svg width="40" height="40" viewBox="0 0 24 24" fill="none" stroke="#3182ce" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
              <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
            </svg>
          </span>
          <h1>OWASPGuard</h1>
          <p className="login-subtitle">AI-Driven DevSecOps Platform</p>
        </div>

        <div className="login-tabs">
          <button
            type="button"
            className={!isSignup ? 'active' : ''}
            onClick={() => { setIsSignup(false); setError(null) }}
          >
            Login
          </button>
          <button
            type="button"
            className={isSignup ? 'active' : ''}
            onClick={() => { setIsSignup(true); setError(null) }}
          >
            Sign Up
          </button>
        </div>

        {error && <div className="login-error">{error}</div>}

        <form onSubmit={handleSubmit} className="login-form">
          {isSignup && (
            <label>
              <span>Username</span>
              <input
                id="signup-username"
                type="text"
                placeholder="Choose a username"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                required
                disabled={loading}
              />
            </label>
          )}
          <label>
            <span>Email</span>
            <input
              id="login-email"
              type="email"
              placeholder="you@example.com"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              required
              disabled={loading}
            />
          </label>
          <label>
            <span>Password</span>
            <input
              id="login-password"
              type="password"
              placeholder="••••••••"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
              disabled={loading}
            />
          </label>
          {isSignup && (
            <p className="signup-role-note">
              New accounts are assigned <strong>Viewer</strong> access. An admin can upgrade your role.
            </p>
          )}
          <button type="submit" className="login-submit" disabled={loading}>
            {loading ? 'Please wait…' : isSignup ? 'Create Account' : 'Login'}
          </button>
        </form>

        <p className="login-footer">
          {isSignup ? 'Already have an account?' : "Don't have an account?"}{' '}
          <button
            type="button"
            className="link-btn"
            onClick={() => { setIsSignup(!isSignup); setError(null) }}
          >
            {isSignup ? 'Login' : 'Sign Up'}
          </button>
        </p>
      </div>
    </div>
  )
}
