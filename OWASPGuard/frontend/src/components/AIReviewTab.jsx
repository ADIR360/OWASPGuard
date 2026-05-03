import { useState, useEffect, useRef, useCallback } from 'react'
import { getAIReviewStats, startAIReview, getAIReviewStatus, triggerAutoTriage } from '../api'

const VERDICT_META = {
  FALSE_POSITIVE: { label: 'False Positive', color: '#ef4444', bg: 'rgba(239,68,68,0.12)', icon: '✕' },
  TRUE_POSITIVE:  { label: 'True Positive',  color: '#10b981', bg: 'rgba(16,185,129,0.12)', icon: '✓' },
  UNCERTAIN:      { label: 'Uncertain',       color: '#f59e0b', bg: 'rgba(245,158,11,0.12)', icon: '?' },
}

const ACTION_META = {
  suppressed:   { label: 'Suppressed', color: '#ef4444' },
  kept_open:    { label: 'Kept Open',  color: '#10b981' },
  needs_review: { label: 'Flag',       color: '#f59e0b' },
}

function ConfidenceGauge({ stats, loading }) {
  if (loading) return <div className="air-gauge-skeleton" />
  if (!stats)  return null

  const { high_confidence: high = 0, medium_confidence: med = 0,
          low_confidence: low = 0, unverified = 0, total_open: total = 0 } = stats

  const segments = [
    { label: 'High ≥0.75',  value: high,       color: '#10b981' },
    { label: 'Medium',       value: med,        color: '#6366f1' },
    { label: 'Low <0.55',    value: low,        color: '#f59e0b' },
    { label: 'Unverified',   value: unverified, color: '#475569' },
  ]
  const pct = v => total > 0 ? ((v / total) * 100).toFixed(1) : 0

  return (
    <div className="air-gauge-card">
      <div className="air-gauge-header">
        <span className="air-gauge-title">Confidence Distribution</span>
        <span className="air-gauge-total">{total} open findings</span>
      </div>

      {/* Stacked bar */}
      <div className="air-gauge-bar-wrap">
        <div className="air-gauge-bar">
          {segments.map(s => s.value > 0 && (
            <div key={s.label} className="air-gauge-bar-seg"
              style={{ width: `${pct(s.value)}%`, background: s.color }}
              title={`${s.label}: ${s.value}`}
            />
          ))}
        </div>
      </div>

      {/* Legend */}
      <div className="air-gauge-legend">
        {segments.map(s => (
          <div key={s.label} className="air-gauge-legend-item">
            <span className="air-gauge-dot" style={{ background: s.color }} />
            <span className="air-gauge-legend-label">{s.label}</span>
            <span className="air-gauge-legend-count">{s.value}</span>
          </div>
        ))}
      </div>

      {stats.needs_ai_review > 0 && (
        <div className="air-gauge-alert">
          <span className="air-gauge-alert-icon">⚠</span>
          <span><strong>{stats.needs_ai_review}</strong> finding{stats.needs_ai_review !== 1 ? 's' : ''} need AI review</span>
        </div>
      )}
    </div>
  )
}

function ResultFeed({ results }) {
  if (!results?.length) return null
  return (
    <div className="air-feed">
      <div className="air-feed-title">Live Result Feed</div>
      <div className="air-feed-list">
        {[...results].reverse().map((r, i) => {
          const vm = VERDICT_META[r.verdict] || {}
          const am = ACTION_META[r.action] || {}
          const file = (r.file_path || '').split('/').slice(-2).join('/')
          const conf = r.confidence != null ? `${(r.confidence * 100).toFixed(0)}%` : '—'
          return (
            <div key={r.id ?? i} className="air-feed-item" style={{ borderLeftColor: vm.color || '#475569' }}>
              <div className="air-feed-top">
                <span className="air-feed-file" title={r.file_path}>{file || '(unknown)'}</span>
                <div className="air-feed-badges">
                  <span className="air-feed-verdict-chip" style={{ background: vm.bg, color: vm.color }}>
                    {vm.icon} {vm.label || r.verdict}
                  </span>
                  <span className="air-feed-conf">{conf}</span>
                  {r.action && (
                    <span className="air-feed-action" style={{ color: am.color }}>→ {am.label}</span>
                  )}
                </div>
              </div>
              {r.reasoning && (
                <p className="air-feed-reasoning">{r.reasoning}</p>
              )}
            </div>
          )
        })}
      </div>
    </div>
  )
}

export function AIReviewTab({ authToken, userRole }) {
  const isAdmin = userRole === 'ADMIN'

  const [stats, setStats]           = useState(null)
  const [statsLoading, setStatsLoading] = useState(true)
  const [reviewState, setReviewState] = useState(null)
  const [threshold, setThreshold]   = useState(0.55)
  const [workers, setWorkers]       = useState(4)
  const [msg, setMsg]               = useState(null)
  const pollRef = useRef(null)

  // ── Load stats on mount ──────────────────────────────────────────────────
  const loadStats = useCallback(async () => {
    setStatsLoading(true)
    try {
      const s = await getAIReviewStats(authToken)
      setStats(s)
    } catch { /* silent */ }
    finally { setStatsLoading(false) }
  }, [authToken])

  useEffect(() => { loadStats() }, [loadStats])

  // ── Poll review status ───────────────────────────────────────────────────
  const stopPoll = useCallback(() => {
    if (pollRef.current) { clearInterval(pollRef.current); pollRef.current = null }
  }, [])

  const startPoll = useCallback(() => {
    stopPoll()
    pollRef.current = setInterval(async () => {
      try {
        const s = await getAIReviewStatus(authToken)
        setReviewState(s)
        if (s.status === 'done' || s.status === 'error') {
          stopPoll()
          loadStats()
        }
      } catch { /* ignore */ }
    }, 2000)
  }, [authToken, stopPoll, loadStats])

  useEffect(() => () => stopPoll(), [stopPoll])

  // ── Hydrate status on mount (if a review is already running) ────────────
  useEffect(() => {
    getAIReviewStatus(authToken)
      .then(s => {
        setReviewState(s)
        if (s.status === 'running' || s.status === 'starting') startPoll()
      })
      .catch(() => {})
  }, [authToken]) // eslint-disable-line

  const isRunning = reviewState?.status === 'running' || reviewState?.status === 'starting'

  const flash = (type, text) => {
    setMsg({ type, text })
    setTimeout(() => setMsg(null), 7000)
  }

  // ── Handlers ─────────────────────────────────────────────────────────────
  const handleFullReview = async () => {
    if (isRunning) return
    try {
      setReviewState({ status: 'starting', progress: 0, total: 0, suppressed: 0, kept: 0, uncertain: 0 })
      await startAIReview(authToken, 'full', null, workers)
      startPoll()
    } catch (e) { flash('err', e.message) }
  }

  const handleAutoTriage = async () => {
    if (isRunning) return
    try {
      setReviewState({ status: 'starting', progress: 0, total: 0, suppressed: 0, kept: 0, uncertain: 0, mode: 'auto_triage' })
      await startAIReview(authToken, 'auto_triage', threshold, workers)
      startPoll()
    } catch (e) { flash('err', e.message) }
  }

  const handleManualTriage = async () => {
    if (isRunning) return
    try {
      await triggerAutoTriage(authToken)
      setReviewState({ status: 'starting', mode: 'auto_triage', progress: 0, total: 0, suppressed: 0, kept: 0, uncertain: 0 })
      startPoll()
      flash('ok', `Auto-triage started — ${workers} parallel workers, threshold ${threshold.toFixed(2)}.`)
    } catch (e) { flash('err', e.message) }
  }

  const progress = reviewState?.total > 0
    ? Math.round((reviewState.progress / reviewState.total) * 100)
    : 0

  return (
    <div className="air-root">
      {/* ── Header ── */}
      <div className="air-header">
        <div className="air-header-left">
          <h2 className="air-title">AI Review Center</h2>
          <p className="air-subtitle">
            Confidence-scored re-verification using Ollama&nbsp;<code>phi3:mini</code>.
            Findings below the threshold are automatically sent through the full AI pipeline.
          </p>
        </div>
        <button className="air-refresh-btn" onClick={loadStats} disabled={statsLoading} title="Refresh stats">
          {statsLoading ? <span className="air-spin" /> : '↻'}
        </button>
      </div>

      {/* ── Flash message ── */}
      {msg && (
        <div className={`air-flash air-flash-${msg.type}`}>{msg.text}</div>
      )}

      {/* ── Confidence Gauge ── */}
      <ConfidenceGauge stats={stats} loading={statsLoading} />

      {/* ── Active Review Progress ── */}
      {reviewState && reviewState.status !== 'idle' && (
        <div className="air-progress-card">
          <div className="air-progress-header">
            <span className="air-progress-title">
              {isRunning ? (
                <><span className="air-pulse" />
                  {reviewState.total === 0
                    ? 'Scoring findings…'
                    : reviewState.mode === 'auto_triage' ? 'Auto-Triage in Progress' : 'Full AI Review in Progress'}
                </>
              ) : reviewState.status === 'done' ? '✓ Review Complete'
                : reviewState.status === 'error' ? '⚠ Review Failed'
                : 'Starting…'}
            </span>
            <span className="air-progress-pct">
              {isRunning && reviewState.total > 0 ? `${progress}%` : ''}
            </span>
          </div>

          {isRunning && (
            <div className="air-prog-bar-bg">
              <div
                className={`air-prog-bar-fill${reviewState.total === 0 ? ' air-prog-indeterminate' : ''}`}
                style={{ width: reviewState.total > 0 ? `${progress || 1}%` : '100%' }}
              />
            </div>
          )}

          <div className="air-progress-meta">
            {reviewState.total > 0 && isRunning && (
              <span>{reviewState.progress} / {reviewState.total} findings checked</span>
            )}
            {reviewState.total === 0 && isRunning && (
              <span>Computing confidence scores for all open findings…</span>
            )}
          </div>

          {(reviewState.status === 'done' || isRunning) && (
            <div className="air-result-chips">
              <div className="air-chip air-chip-red">
                <span className="air-chip-num">{reviewState.suppressed ?? 0}</span>
                <span className="air-chip-lbl">Suppressed</span>
              </div>
              <div className="air-chip air-chip-green">
                <span className="air-chip-num">{reviewState.kept ?? 0}</span>
                <span className="air-chip-lbl">Kept Open</span>
              </div>
              <div className="air-chip air-chip-amber">
                <span className="air-chip-num">{reviewState.uncertain ?? 0}</span>
                <span className="air-chip-lbl">Flagged</span>
              </div>
            </div>
          )}

          {reviewState.status === 'error' && (
            <div className="air-error-box">⚠ {reviewState.error || 'Unknown error'}</div>
          )}

          {/* Live feed */}
          <ResultFeed results={reviewState.results} />
        </div>
      )}

      {/* ── Manual Triggers (admin only) ── */}
      {isAdmin && (
        <div className="air-section">
          <h3 className="air-section-title">Manual Triggers</h3>
          <p className="air-section-desc">
            Manually initiate AI re-verification. Both actions run in the background — 
            you can navigate away and return to check progress.
          </p>

          <div className="air-trigger-grid">
            {/* Full Review */}
            <div className="air-trigger-card air-trigger-full">
              <div className="air-trigger-icon">🔍</div>
              <div className="air-trigger-body">
                <div className="air-trigger-name">Deep AI History Review</div>
                <div className="air-trigger-desc">
                  Sends <strong>every</strong> open finding through the 2-stage pipeline:
                  instant heuristic pre-filter, then parallel Ollama for ambiguous findings.
                  FPs at ≥75% confidence are auto-ignored. UNCERTAIN findings are flagged.
                </div>
              </div>
              <button
                className="air-trigger-btn air-trigger-btn-primary"
                onClick={handleFullReview}
                disabled={isRunning}
              >
                {isRunning && (reviewState?.mode !== 'auto_triage')
                  ? <><span className="air-spin-sm" /> Running…</>
                  : 'Start Full Review'}
              </button>
            </div>

            {/* Auto Triage */}
            <div className="air-trigger-card air-trigger-triage">
              <div className="air-trigger-icon">⚡</div>
              <div className="air-trigger-body">
                <div className="air-trigger-name">Smart Auto-Triage</div>
                <div className="air-trigger-desc">
                  Only processes findings whose composite confidence score falls below the threshold.
                  Skips already-confirmed FPs. Ideal for post-scan cleanup.
                </div>
                <div className="air-threshold-row">
                  <label className="air-threshold-label">Threshold: <strong>{threshold.toFixed(2)}</strong></label>
                  <input
                    type="range" min="0.30" max="0.80" step="0.05"
                    value={threshold}
                    onChange={e => setThreshold(parseFloat(e.target.value))}
                    className="air-slider"
                    disabled={isRunning}
                  />
                  <div className="air-slider-labels">
                    <span>Strict (0.30)</span><span>Permissive (0.80)</span>
                  </div>
                </div>
              </div>
              <button
                className="air-trigger-btn air-trigger-btn-secondary"
                onClick={handleAutoTriage}
                disabled={isRunning}
              >
                {isRunning && reviewState?.mode === 'auto_triage'
                  ? <><span className="air-spin-sm" /> Running…</>
                  : 'Run Auto-Triage'}
              </button>
            </div>
          </div>

          {/* Shared Workers Slider */}
          <div className="air-workers-row">
            <div className="air-workers-label">
              <span>⚡ Parallel Workers</span>
              <strong className="air-workers-value">{workers}</strong>
              <span className="air-workers-hint">
                — {workers} Ollama calls run simultaneously (~{workers}× faster than sequential)
              </span>
            </div>
            <input
              type="range" min="1" max="8" step="1"
              value={workers}
              onChange={e => setWorkers(parseInt(e.target.value))}
              className="air-slider"
              disabled={isRunning}
            />
            <div className="air-slider-labels">
              <span>1 (safe)</span><span>8 (max)</span>
            </div>
          </div>
        </div>
      )}

      {/* ── Auto-Triage Settings ── */}
      {isAdmin && (
        <div className="air-section">
          <h3 className="air-section-title">Automatic Post-Scan Triage</h3>
          <p className="air-section-desc">
            After every new scan completes, findings below the confidence threshold are automatically
            queued for AI re-verification. Confirmed FPs are suppressed before they ever appear in the dashboard.
          </p>
          <div className="air-autotriage-card">
            <div className="air-autotriage-row">
              <div>
                <div className="air-autotriage-label">Trigger Auto-Triage Now</div>
                <div className="air-autotriage-sublabel">
                  Re-verify all low-confidence findings using current threshold ({threshold.toFixed(2)})
                </div>
              </div>
              <button className="air-trigger-btn air-trigger-btn-ghost" onClick={handleManualTriage} disabled={isRunning}>
                {isRunning ? <><span className="air-spin-sm" /> Running…</> : '⚡ Run Now'}
              </button>
            </div>

            <div className="air-autotriage-info">
              <div className="air-info-pill">
                <span className="air-info-dot air-dot-green" />
                Auto-triage configured — threshold {threshold.toFixed(2)}
              </div>
              <div className="air-info-pill">
                <span className="air-info-dot air-dot-blue" />
                FP suppress threshold: 75% AI confidence
              </div>
              <div className="air-info-pill">
                <span className="air-info-dot air-dot-amber" />
                UNCERTAIN findings flagged for human review
              </div>
            </div>
          </div>
        </div>
      )}

      {!isAdmin && (
        <div className="air-no-access">
          <span className="air-no-access-icon">🔒</span>
          <p>AI Review controls are available to administrators only.</p>
        </div>
      )}
    </div>
  )
}
