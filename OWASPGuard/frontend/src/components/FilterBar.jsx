import { useState, useEffect, useRef, useCallback } from 'react'
import { getApiBase } from '../api'
import { useAuth } from './AuthContext'
import { useRefreshTick } from './DataRefreshContext'

const SEV_COLORS = {
  CRITICAL: { bg: 'rgba(239,68,68,0.18)', color: '#fca5a5', dot: '#ef4444' },
  HIGH:     { bg: 'rgba(249,115,22,0.18)', color: '#fdba74', dot: '#f97316' },
  MEDIUM:   { bg: 'rgba(234,179,8,0.18)',  color: '#fde047', dot: '#eab308' },
  LOW:      { bg: 'rgba(34,197,94,0.18)',  color: '#86efac', dot: '#22c55e' },
  INFO:     { bg: 'rgba(100,116,139,0.18)', color: '#94a3b8', dot: '#64748b' },
}

/* ── Debounce hook ── */
function useDebounce(value, delay) {
  const [debounced, setDebounced] = useState(value)
  useEffect(() => {
    const t = setTimeout(() => setDebounced(value), delay)
    return () => clearTimeout(t)
  }, [value, delay])
  return debounced
}

export function FilterBar({ filters, onChange, resultCount, loading }) {
  const { token } = useAuth()
  const tick = useRefreshTick()   // refresh filter options when global tick fires
  const [meta, setMeta] = useState({ severities: [], owasp_categories: [], scan_types: [], repos: [] })
  const [metaLoading, setMetaLoading] = useState(true)
  const [searchInput, setSearchInput] = useState(filters.search || '')
  const debouncedSearch = useDebounce(searchInput, 300)
  const searchRef = useRef(null)

  // Reload filter metadata on mount AND whenever a new scan completes (tick)
  useEffect(() => {
    if (!token) return
    setMetaLoading(true)
    fetch(`${getApiBase()}/dashboard/filter-meta?_t=${Date.now()}`, {
      headers: {
        Authorization: `Bearer ${token}`,
        'Cache-Control': 'no-cache',
        'Pragma': 'no-cache',
      },
      cache: 'no-store',
    })
      .then(r => r.ok ? r.json() : Promise.reject())
      .then(data => { setMeta(data); setMetaLoading(false) })
      .catch(() => setMetaLoading(false))
  }, [token, tick])

  // Sync debounced search → parent
  useEffect(() => {
    onChange(f => ({ ...f, search: debouncedSearch }))
  }, [debouncedSearch]) // eslint-disable-line

  const set = useCallback((key, val) => {
    onChange(f => ({ ...f, [key]: val }))
  }, [onChange])

  const clearAll = () => {
    setSearchInput('')
    onChange({ severity: 'ALL', owasp: 'ALL', scan_type: 'ALL', repo_id: 'ALL', search: '' })
  }

  // Count active filters
  const activeCount = [
    filters.severity !== 'ALL',
    filters.owasp !== 'ALL',
    filters.scan_type !== 'ALL',
    filters.repo_id !== 'ALL',
    !!filters.search,
  ].filter(Boolean).length

  return (
    <div className="filter-bar">
      {/* Search */}
      <div className="filter-search-wrap">
        <span className="filter-search-icon">⌕</span>
        <input
          ref={searchRef}
          className="filter-search"
          type="text"
          placeholder="Search file, description, type…"
          value={searchInput}
          onChange={e => setSearchInput(e.target.value)}
          spellCheck={false}
        />
        {searchInput && (
          <button className="filter-search-clear" onClick={() => { setSearchInput(''); searchRef.current?.focus() }}>
            ✕
          </button>
        )}
      </div>

      {/* Severity pills */}
      <div className="filter-group">
        <span className="filter-group-label">Severity</span>
        <div className="filter-pills">
          <button
            className={`filter-pill ${filters.severity === 'ALL' ? 'active all' : ''}`}
            onClick={() => set('severity', 'ALL')}
          >All</button>
          {(meta.severities.length > 0 ? meta.severities : ['CRITICAL','HIGH','MEDIUM','LOW','INFO']).map(s => {
            const c = SEV_COLORS[s] || SEV_COLORS.INFO
            const isActive = filters.severity === s
            return (
              <button
                key={s}
                className={`filter-pill filter-pill-sev ${isActive ? 'active' : ''}`}
                style={isActive ? { background: c.bg, color: c.color, borderColor: c.dot } : {}}
                onClick={() => set('severity', isActive ? 'ALL' : s)}
              >
                <span className="filter-pill-dot" style={{ background: c.dot }} />
                {s}
              </button>
            )
          })}
        </div>
      </div>

      {/* OWASP Category */}
      {meta.owasp_categories.length > 0 && (
        <div className="filter-group">
          <span className="filter-group-label">OWASP</span>
          <div className="filter-select-wrap">
            <select
              className="filter-select"
              value={filters.owasp}
              onChange={e => set('owasp', e.target.value)}
            >
              <option value="ALL">All Categories</option>
              {meta.owasp_categories.map(c => (
                <option key={c} value={c}>{c}</option>
              ))}
            </select>
            <span className="filter-select-arrow">▾</span>
          </div>
        </div>
      )}

      {/* Scan Type */}
      {meta.scan_types.length > 1 && (
        <div className="filter-group">
          <span className="filter-group-label">Scan Type</span>
          <div className="filter-pills">
            <button
              className={`filter-pill ${filters.scan_type === 'ALL' ? 'active all' : ''}`}
              onClick={() => set('scan_type', 'ALL')}
            >All</button>
            {meta.scan_types.map(st => (
              <button
                key={st}
                className={`filter-pill ${filters.scan_type === st ? 'active' : ''}`}
                onClick={() => set('scan_type', filters.scan_type === st ? 'ALL' : st)}
              >
                {st}
              </button>
            ))}
          </div>
        </div>
      )}

      {/* Repository */}
      {meta.repos.length > 1 && (
        <div className="filter-group">
          <span className="filter-group-label">Repo</span>
          <div className="filter-select-wrap">
            <select
              className="filter-select"
              value={filters.repo_id}
              onChange={e => set('repo_id', e.target.value === 'ALL' ? 'ALL' : Number(e.target.value))}
            >
              <option value="ALL">All Repos</option>
              {meta.repos.map(r => (
                <option key={r.id} value={r.id}>{r.name}</option>
              ))}
            </select>
            <span className="filter-select-arrow">▾</span>
          </div>
        </div>
      )}

      {/* Active filter summary + clear */}
      <div className="filter-bar-actions">
        {loading && <div className="filter-spinner" />}
        {resultCount != null && !loading && (
          <span className="filter-result-count">
            <strong>{resultCount}</strong> result{resultCount !== 1 ? 's' : ''}
          </span>
        )}
        {activeCount > 0 && (
          <button className="filter-clear-btn" onClick={clearAll}>
            <span className="filter-active-badge">{activeCount}</span>
            Clear filters
          </button>
        )}
      </div>
    </div>
  )
}
