/**
 * DataRefreshContext — global auto-polling for OWASPGuard.
 *
 * Provides:
 *   - useRefreshTick()   → number that increments every POLL_MS (20 s)
 *   - useManualRefresh() → { tick, refresh() } — tick + manual trigger
 *   - RefreshIndicator   → "● Live" pill component
 */
import { createContext, useContext, useState, useEffect, useCallback, useRef } from 'react'

const POLL_MS = 5 * 60 * 1000   // 5-minute global refresh cycle

const RefreshCtx = createContext({ tick: 0, refresh: () => {} })

export function DataRefreshProvider({ children }) {
  const [tick, setTick] = useState(0)
  const timerRef = useRef(null)

  const bumpTick = useCallback(() => setTick(t => t + 1), [])

  // Auto-poll every POLL_MS
  useEffect(() => {
    timerRef.current = setInterval(bumpTick, POLL_MS)
    return () => clearInterval(timerRef.current)
  }, [bumpTick])

  // Manual refresh resets the timer so the next auto-poll is POLL_MS away
  const refresh = useCallback(() => {
    clearInterval(timerRef.current)
    bumpTick()
    timerRef.current = setInterval(bumpTick, POLL_MS)
  }, [bumpTick])

  return (
    <RefreshCtx.Provider value={{ tick, refresh }}>
      {children}
    </RefreshCtx.Provider>
  )
}

export function useRefreshTick() {
  return useContext(RefreshCtx).tick
}

export function useManualRefresh() {
  return useContext(RefreshCtx)
}

/** "● Live" pill — shows pulse dot + countdown ring */
export function RefreshIndicator({ loading }) {
  const { refresh } = useContext(RefreshCtx)
  const [countdown, setCountdown] = useState(POLL_MS / 1000)
  const cdRef = useRef(null)

  // Reset and run countdown whenever parent refreshes (tick changes from outside)
  const resetCountdown = useCallback(() => {
    setCountdown(POLL_MS / 1000)
    clearInterval(cdRef.current)
    cdRef.current = setInterval(() => {
      setCountdown(c => {
        if (c <= 1) { clearInterval(cdRef.current); return POLL_MS / 1000 }
        return c - 1
      })
    }, 1000)
  }, [])

  useEffect(() => {
    resetCountdown()
    return () => clearInterval(cdRef.current)
  }, [resetCountdown])

  return (
    <button
      className={`refresh-indicator-btn ${loading ? 'refreshing' : ''}`}
      onClick={refresh}
      title={`Auto-refreshes every 5 min. Click to refresh now.`}
    >
      <span className={`live-dot ${loading ? 'pulse-fast' : 'pulse-slow'}`} />
      {loading
        ? 'Refreshing…'
        : countdown >= 60
          ? `Live · ${Math.ceil(countdown / 60)}m`
          : `Live · ${countdown}s`
      }
      <svg className="refresh-icon" width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round">
        <polyline points="23 4 23 10 17 10"/>
        <polyline points="1 20 1 14 7 14"/>
        <path d="M3.51 9a9 9 0 0114.85-3.36L23 10M1 14l4.64 4.36A9 9 0 0020.49 15"/>
      </svg>
    </button>
  )
}
