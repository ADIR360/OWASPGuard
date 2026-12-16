import { useState, useEffect, useRef, useCallback } from 'react'
import { getAIReviewStats, startAIReview, getAIReviewStatus, triggerAutoTriage,
         getFPMetrics, promoteFPToWhitelist, rejectFPWhitelist, unsuppressFPPattern,
         getFPRetrainHistory, getGNNTrainingProgress, triggerGNNTraining } from '../api'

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

      {/* ── FP Metrics Dashboard ── */}
      <FPMetricsSection authToken={authToken} isAdmin={isAdmin} />
    </div>
  )
}

// ─── FP Metrics Bar chart (pure CSS) ────────────────────────────────────────
function FPBarChart({ data, colorKey }) {
  if (!data?.length) return <p className="fpm-empty">No data yet</p>
  const max = Math.max(...data.map(d => d.count), 1)
  return (
    <div className="fpm-bar-chart">
      {data.map((d, i) => (
        <div key={i} className="fpm-bar-row">
          <span className="fpm-bar-label" title={d[colorKey]}>{d[colorKey] || '—'}</span>
          <div className="fpm-bar-bg">
            <div className="fpm-bar-fill" style={{ width: `${(d.count / max) * 100}%` }} />
          </div>
          <span className="fpm-bar-count">{d.count}</span>
        </div>
      ))}
    </div>
  )
}

// ─── 30-day trend sparkline (SVG) ───────────────────────────────────────────
function FPTrendLine({ daily }) {
  if (!daily?.length) return <p className="fpm-empty">No trend data yet</p>
  const W = 320, H = 60, pad = 4
  const max = Math.max(...daily.map(d => d.count), 1)
  const pts = daily.map((d, i) => {
    const x = pad + (i / Math.max(daily.length - 1, 1)) * (W - pad * 2)
    const y = H - pad - ((d.count / max) * (H - pad * 2))
    return `${x},${y}`
  })
  return (
    <div className="fpm-trend-wrap">
      <svg viewBox={`0 0 ${W} ${H}`} className="fpm-sparkline">
        <polyline points={pts.join(' ')} fill="none" stroke="var(--accent)" strokeWidth="2" strokeLinejoin="round" />
        {daily.map((d, i) => {
          const [x, y] = pts[i].split(',').map(Number)
          return <circle key={i} cx={x} cy={y} r="3" fill="var(--accent)">
            <title>{d.day}: {d.count}</title>
          </circle>
        })}
      </svg>
      <div className="fpm-trend-labels">
        <span>{daily[0]?.day}</span>
        <span>{daily[daily.length - 1]?.day}</span>
      </div>
    </div>
  )
}

// ─── Suppressed patterns table ───────────────────────────────────────────────
function FPPatternTable({ patterns, onPromote, onUnsuppress, isAdmin, type }) {
  if (!patterns?.length) return <p className="fpm-empty">None yet — great job! 🎉</p>
  return (
    <div className="fpm-table-wrap">
      <table className="fpm-table">
        <thead>
          <tr>
            <th>Rule</th><th>Ext</th><th>Node</th>
            <th>Dismissals</th><th>Repos</th>
            {isAdmin && <th>Actions</th>}
          </tr>
        </thead>
        <tbody>
          {patterns.map(p => (
            <tr key={p.full_fingerprint}>
              <td><code className="fpm-code">{p.rule_id || '—'}</code></td>
              <td><span className="fpm-ext-badge">{p.file_extension || '*'}</span></td>
              <td><span className="fpm-node-label">{p.ast_node_type || '—'}</span></td>
              <td><strong className="fpm-count">{p.dismiss_count}</strong></td>
              <td>{p.repo_count}</td>
              {isAdmin && (
                <td className="fpm-actions-cell">
                  {type === 'suppressed' && (
                    <>
                      {p.whitelist_candidate && (
                        <button className="fpm-btn fpm-btn-promote" onClick={() => onPromote(p.full_fingerprint)}>
                          ✓ Promote
                        </button>
                      )}
                      <button className="fpm-btn fpm-btn-unsuppress" onClick={() => onUnsuppress(p.full_fingerprint)}>
                        ↩ Unsuppress
                      </button>
                    </>
                  )}
                  {type === 'candidates' && (
                    <button className="fpm-btn fpm-btn-promote" onClick={() => onPromote(p.full_fingerprint)}>
                      ✓ Whitelist
                    </button>
                  )}
                </td>
              )}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

// =============================================================================
// GNN Live Training Progress Panel
// =============================================================================
const PHASE_META = {
  idle:         { label: 'Idle — waiting for next scheduled run',        color: '#64748b', icon: '⏸️' },
  collecting:   { label: 'Collecting labeled findings from DB…',         color: '#6366f1', icon: '📦' },
  fetching_web: { label: 'Fetching real-world CVE data from NVD…',       color: '#3b82f6', icon: '🌐' },
  building:     { label: 'Building CPG graphs + metadata stubs…',        color: '#8b5cf6', icon: '🔧' },
  training:     { label: 'Training GCN model (epoch-by-epoch)…',        color: '#f59e0b', icon: '🧠' },
  saving:       { label: 'Saving checkpoint to disk…',                  color: '#10b981', icon: '💾' },
  done:         { label: 'Training complete — model updated',            color: '#10b981', icon: '✓' },
  error:        { label: 'Training failed — see error below',            color: '#ef4444', icon: '⚠️' },
  unavailable:  { label: 'Progress tracker unavailable',                color: '#64748b', icon: '❓' },
}

function GNNLiveProgress({ authToken }) {
  const [prog, setProg] = useState(null)
  const [triggering, setTriggering] = useState(false)
  const [trigMsg, setTrigMsg] = useState(null)
  const intervalRef = useRef(null)

  const fetchProgress = useCallback(async () => {
    try {
      const p = await getGNNTrainingProgress(authToken)
      setProg(p)
    } catch { /* silent */ }
  }, [authToken])

  useEffect(() => {
    fetchProgress()
    // Poll fast when training, slow when idle
    const schedule = () => {
      intervalRef.current = setTimeout(async () => {
        await fetchProgress()
        schedule()
      }, prog?.is_running ? 2000 : 10000)
    }
    schedule()
    return () => clearTimeout(intervalRef.current)
  }, [fetchProgress, prog?.is_running])

  const handleTrigger = async () => {
    setTriggering(true); setTrigMsg(null)
    try {
      const r = await triggerGNNTraining(authToken)
      setTrigMsg({ ok: true, text: r.status === 'already_running'
        ? `Already running (${r.phase})`
        : `Training started — ${r.label_count?.toLocaleString()} labels queued` })
      setTimeout(fetchProgress, 1500)
    } catch(e) {
      setTrigMsg({ ok: false, text: e.message })
    } finally { setTriggering(false) }
  }

  if (!prog) return (
    <div className="gnn-live-card">
      <div className="gnn-live-loading">⏳ Loading training status…</div>
    </div>
  )

  const pm = PHASE_META[prog.phase] || PHASE_META.idle
  const epochPct = prog.total_epochs > 0 ? Math.round((prog.epoch / prog.total_epochs) * 100) : 0
  const graphPct = prog.samples_total > 0 ? Math.round((prog.graphs_built / prog.samples_total) * 100) : 0
  const elapsedStr = (s) => {
    if (!s) return '—'
    if (s < 60) return `${Math.round(s)}s`
    if (s < 3600) return `${Math.floor(s/60)}m ${Math.round(s%60)}s`
    return `${Math.floor(s/3600)}h ${Math.floor((s%3600)/60)}m`
  }

  return (
    <div className="gnn-live-card">
      {/* Header row */}
      <div className="gnn-live-header">
        <div className="gnn-live-title">
          <span className="gnn-live-icon">{pm.icon}</span>
          <div>
            <div className="gnn-live-heading">GNN Training Monitor</div>
            <div className="gnn-live-phase" style={{ color: pm.color }}>{pm.label}</div>
          </div>
          {prog.is_running && <span className="gnn-live-spinner" />}
        </div>
        <button
          className={`gnn-train-btn ${prog.is_running ? 'running' : ''}`}
          onClick={handleTrigger} disabled={prog.is_running || triggering}
        >
          {prog.is_running ? '⟳ Training…' : triggering ? 'Starting…' : '▶ Train Now'}
        </button>
      </div>

      {trigMsg && (
        <div className={`gnn-trig-msg ${trigMsg.ok ? 'ok' : 'err'}`}>{trigMsg.text}</div>
      )}

      {/* Stats row */}
      <div className="gnn-live-stats">
        <div className="gnn-live-stat">
          <span className="gnn-ls-val">{(prog.local_samples || prog.last_samples || 0).toLocaleString()}</span>
          <span className="gnn-ls-lbl">Local Samples</span>
        </div>
        <div className="gnn-live-stat">
          <span className="gnn-ls-val" style={{color: prog.web_enabled ? '#3b82f6' : '#64748b'}}>
            {(prog.web_samples || 0).toLocaleString()}
          </span>
          <span className="gnn-ls-lbl">🌐 Web (NVD)</span>
        </div>
        <div className="gnn-live-stat">
          <span className="gnn-ls-val" style={{ color: prog.last_f1_after != null ? '#10b981' : 'inherit' }}>
            {prog.last_f1_after != null ? `${(prog.last_f1_after * 100).toFixed(1)}%` : '—'}
          </span>
          <span className="gnn-ls-lbl">Best Val F1</span>
        </div>
        <div className="gnn-live-stat">
          <span className="gnn-ls-val">{prog.run_count ?? 0}</span>
          <span className="gnn-ls-lbl">Total Runs</span>
        </div>
        <div className="gnn-live-stat">
          <span className="gnn-ls-val">{elapsedStr(prog.is_running ? prog.elapsed_s : prog.last_duration_s)}</span>
          <span className="gnn-ls-lbl">{prog.is_running ? 'Elapsed' : 'Last Duration'}</span>
        </div>
        <div className="gnn-live-stat">
          <span className="gnn-ls-val" style={{ color: prog.checkpoint_exists ? '#10b981' : '#f59e0b' }}>
            {prog.checkpoint_exists ? '✓ On Disk' : 'None'}
          </span>
          <span className="gnn-ls-lbl">Checkpoint</span>
        </div>
      </div>

      {/* Web data source pill */}
      {(prog.web_samples > 0 || prog.phase === 'fetching_web') && (
        <div className="gnn-web-pill">
          <span className="gnn-web-dot" />
          <span>
            {prog.phase === 'fetching_web'
              ? '🌐 Fetching CVE data from NVD REST API…'
              : `🌐 ${prog.web_source || 'NVD CVE 2.0'} — ${(prog.web_samples||0).toLocaleString()} augmentation samples`}
          </span>
        </div>
      )}
      {/* Graph building progress */}
      {(prog.phase === 'building' || (prog.graphs_built > 0 && prog.phase !== 'idle')) && (
        <div className="gnn-progress-section">
          <div className="gnn-progress-label">
            <span>🔧 Graph Build: {prog.graphs_built?.toLocaleString()} built / {prog.graphs_failed || 0} fallback / {prog.samples_total?.toLocaleString()} total</span>
            <span>{graphPct}%</span>
          </div>
          <div className="gnn-prog-bg">
            <div className="gnn-prog-fill" style={{ width: `${graphPct}%`, background: '#8b5cf6' }} />
          </div>
        </div>
      )}

      {/* Epoch training progress */}
      {(prog.phase === 'training' || prog.epoch > 0) && (
        <div className="gnn-progress-section">
          <div className="gnn-progress-label">
            <span>🧠 Epoch {prog.epoch} / {prog.total_epochs}</span>
            <span style={{ gap: 16, display: 'flex' }}>
              {prog.train_loss != null && <span>loss: <strong>{prog.train_loss}</strong></span>}
              {prog.val_f1 != null && <span>val F1: <strong style={{color:'#10b981'}}>{(prog.val_f1 * 100).toFixed(1)}%</strong></span>}
              {prog.best_f1 != null && <span>best: <strong style={{color:'#6366f1'}}>{(prog.best_f1 * 100).toFixed(1)}%</strong></span>}
              {prog.patience_left != null && <span>patience: <strong>{prog.patience_left}</strong></span>}
            </span>
          </div>
          <div className="gnn-prog-bg">
            <div className={`gnn-prog-fill ${prog.phase === 'training' ? 'animated' : ''}`}
              style={{ width: `${epochPct}%`, background: 'linear-gradient(90deg,#6366f1,#8b5cf6)' }} />
          </div>
        </div>
      )}

      {/* F1 improvement pill — always visible when data exists */}
      {prog.last_f1_before != null && prog.last_f1_after != null && (
        <div className="gnn-f1-pill">
          <span>Last run:</span>
          <span>F1 {(prog.last_f1_before * 100).toFixed(1)}% → <strong style={{color:'#10b981'}}>{(prog.last_f1_after * 100).toFixed(1)}%</strong></span>
          <span className={`gnn-f1-delta ${prog.last_f1_after > prog.last_f1_before ? 'up' : 'dn'}`}>
            {prog.last_f1_after > prog.last_f1_before
              ? `▲ +${((prog.last_f1_after - prog.last_f1_before)*100).toFixed(1)}%`
              : `▼ ${((prog.last_f1_after - prog.last_f1_before)*100).toFixed(1)}%`}
          </span>
          <span className="gnn-f1-eps">{prog.last_epochs} epochs · {prog.last_samples?.toLocaleString()} samples</span>
        </div>
      )}

      {/* Error */}
      {prog.error && prog.phase === 'error' && (
        <div className="gnn-live-error">⚠️ {prog.error}</div>
      )}

      {prog.last_run_at && (
        <div className="gnn-live-footer">
          Last trained: {new Date(prog.last_run_at).toLocaleString()}
          {prog.checkpoint_age_h != null && (
            <span style={{marginLeft: 8, color: prog.checkpoint_age_h < 24 ? '#10b981' : '#f59e0b'}}>
              ({prog.checkpoint_age_h < 1
                ? `${Math.round(prog.checkpoint_age_h * 60)}m ago`
                : `${prog.checkpoint_age_h.toFixed(1)}h ago`})
            </span>
          )}
          {prog.phase === 'idle' && <span> · next auto-run after new labels</span>}
        </div>
      )}
      {!prog.last_run_at && prog.checkpoint_exists && (
        <div className="gnn-live-footer" style={{color:'#10b981'}}>
          ✓ Trained model loaded from disk · click <strong>Train Now</strong> to retrain
        </div>
      )}
      {!prog.last_run_at && !prog.checkpoint_exists && (
        <div className="gnn-live-footer" style={{color:'#f59e0b'}}>
          No model trained yet · click <strong>▶ Train Now</strong> to start baseline training
        </div>
      )}
    </div>
  )
}

// =============================================================================
// GNN Model Status Card (compact version kept for overview section)
// =============================================================================
function GNNStatusCard({ gnn, loading }) {
  if (loading) return <div className="gnn-card gnn-card-skeleton"><div className="gnn-skeleton-line" /><div className="gnn-skeleton-line short" /></div>
  if (!gnn) return null

  const isLearned = gnn.model_version && gnn.model_version !== 'deterministic-v1'
  const f1Pct = gnn.f1_score != null ? `${(gnn.f1_score * 100).toFixed(1)}%` : '—'
  // Progress = how far we are to next scheduled retrain trigger
  const threshold = gnn.next_retrain_in != null ? (gnn.next_retrain_in + (gnn.trained_on || 0)) : 500
  const done = threshold > 0 ? Math.max(0, threshold - (gnn.next_retrain_in ?? threshold)) : 0
  const retrainPct = threshold > 0 ? Math.min(100, (done / threshold) * 100) : 0

  return (
    <div className="gnn-card">
      <div className="gnn-card-header">
        <span className="gnn-icon">🧬</span>
        <div className="gnn-header-body">
          <div className="gnn-title">GNN Model Status</div>
          <div className="gnn-subtitle">Graph Convolutional Network · Phase 4 Learnable Engine</div>
        </div>
        <span className={`gnn-model-badge ${isLearned ? 'learned' : 'deterministic'}`}>
          {isLearned ? '✦ LEARNED' : '⬡ DETERMINISTIC'}
        </span>
      </div>

      <div className="gnn-stats-grid">
        <div className="gnn-stat">
          <span className="gnn-stat-val">{gnn.model_version || 'deterministic-v1'}</span>
          <span className="gnn-stat-lbl">Active Version</span>
        </div>
        <div className="gnn-stat">
          <span className="gnn-stat-val">{gnn.epoch ?? 0}</span>
          <span className="gnn-stat-lbl">Training Epochs</span>
        </div>
        <div className="gnn-stat">
          <span className="gnn-stat-val" style={{ color: gnn.f1_score != null ? '#10b981' : 'var(--text-muted)' }}>{f1Pct}</span>
          <span className="gnn-stat-lbl">Best F1 Score</span>
        </div>
        <div className="gnn-stat">
          <span className="gnn-stat-val">{(gnn.trained_on ?? 0).toLocaleString()}</span>
          <span className="gnn-stat-lbl">Training Labels</span>
        </div>
        <div className="gnn-stat">
          <span className="gnn-stat-val">{gnn.hidden_dim ?? 64}</span>
          <span className="gnn-stat-lbl">Hidden Dim</span>
        </div>
        <div className="gnn-stat">
          <span className="gnn-stat-val">{gnn.retrain_count ?? 0}</span>
          <span className="gnn-stat-lbl">Total Retrains</span>
        </div>
      </div>

      {/* Retrain progress */}
      <div className="gnn-retrain-progress">
        <div className="gnn-progress-header">
          <span className="gnn-progress-lbl">
            {gnn.retrain_in_progress
              ? '⟳ Retraining in progress…'
              : gnn.next_retrain_in === 0
                ? '🎯 Ready to retrain — training will start shortly'
                : `Labels to next threshold trigger: ${(gnn.next_retrain_in ?? 0).toLocaleString()}`}
          </span>
          <span className="gnn-progress-hint">threshold: {(500).toLocaleString()}</span>
        </div>
        <div className="gnn-progress-bar-bg">
          <div className={`gnn-progress-bar-fill${gnn.retrain_in_progress ? ' gnn-prog-anim' : ''}`}
            style={{ width: gnn.retrain_in_progress ? '100%' : `${Math.min(100, retrainPct)}%` }} />
        </div>
      </div>

      <div className="gnn-checkpoint-row">
        <span className={`gnn-checkpoint-dot ${gnn.checkpoint_exists ? 'present' : 'absent'}`} />
        <span className="gnn-checkpoint-lbl">
          {gnn.checkpoint_exists ? '✓ Trained checkpoint on disk' : '○ No checkpoint — deterministic heuristics active'}
        </span>
      </div>
    </div>
  )
}

// ─── GNN Signal Breakdown ─────────────────────────────────────────────────────
function GNNSignalBreakdown({ breakdown, loading }) {
  if (loading) return null
  if (!breakdown) return null

  const signals = [
    { key: 'fp_feedback',      label: 'FP Feedback (user-confirmed)',   color: '#ef4444', icon: '👤', cls: 'sig-fp'       },
    { key: 'ai_verified_fp',   label: 'AI-Verified False Positives',    color: '#f59e0b', icon: '🤖', cls: 'sig-ai-fp'    },
    { key: 'ai_verified_tp',   label: 'AI-Verified True Positives',     color: '#10b981', icon: '🤖', cls: 'sig-ai-tp'    },
    { key: 'exploit_confirmed',label: 'Exploit-Confirmed (label-1)',     color: '#6366f1', icon: '💥', cls: 'sig-exploit'  },
    { key: 'auto_suppressed',  label: 'Auto-Suppressed Patterns',       color: '#64748b', icon: '🚫', cls: 'sig-suppress' },
  ]
  const total = breakdown.total_labels || 1
  const maxVal = Math.max(...signals.map(s => breakdown[s.key] || 0), 1)

  return (
    <div className="gnn-signal-card">
      <div className="gnn-signal-header">
        <span>📊 Training Signal Breakdown</span>
        <span className="gnn-signal-total">{(breakdown.total_labels || 0).toLocaleString()} total labels</span>
      </div>
      <div className="gnn-signal-list">
        {signals.map(s => {
          const val = breakdown[s.key] || 0
          const pct = maxVal > 0 ? (val / maxVal) * 100 : 0
          return (
            <div key={s.key} className={`gnn-signal-row ${s.cls}`}>
              <span className="gnn-signal-icon">{s.icon}</span>
              <span className="gnn-signal-lbl" title={s.label}>{s.label}</span>
              <div className="gnn-signal-bar-bg">
                <div className="gnn-signal-bar-fill" style={{ width: `${pct}%`, background: s.color }} />
              </div>
              <span className="gnn-signal-count" style={{ color: s.color }}>{val.toLocaleString()}</span>
              <span className="gnn-signal-pct">{total > 0 ? `${((val/total)*100).toFixed(1)}%` : '—'}</span>
            </div>
          )
        })}
      </div>
    </div>
  )
}

// ─── Retrain History Table ────────────────────────────────────────────────────
function RetrainHistoryTable({ runs }) {
  if (!runs?.length) return (
    <div className="gnn-no-history">
      <span style={{ fontSize: '2rem' }}>🧬</span>
      <p>No retraining runs yet. The GNN will begin training automatically once {500} labelled findings accumulate.</p>
    </div>
  )
  return (
    <div className="gnn-history-wrap">
      <table className="gnn-history-table">
        <thead><tr>
          <th>Date</th><th>Labels Used</th><th>F1 Before</th><th>F1 After</th>
          <th>Duration</th><th>Model</th><th>Notes</th>
        </tr></thead>
        <tbody>
          {runs.map((r, i) => (
            <tr key={i}>
              <td className="gnn-ts">
                {r.triggered_at ? new Date(r.triggered_at).toLocaleString() : '—'}
                {r.source === 'sidecar' && (
                  <span title="Data from local sidecar file (pre-DB-bridge)" style={{
                    fontSize:'0.7rem', marginLeft:4, padding:'1px 5px',
                    background:'rgba(99,102,241,0.2)', color:'#818cf8', borderRadius:3
                  }}>sidecar</span>
                )}
              </td>
              <td><strong>{r.training_size?.toLocaleString() ?? '—'}</strong>
                {r.run_count > 1 && <span style={{fontSize:'0.75rem',marginLeft:4,color:'#94a3b8'}}>({r.run_count} total runs)</span>}
              </td>
              <td>{r.f1_before != null ? `${(r.f1_before * 100).toFixed(1)}%` : '—'}</td>
              <td style={{ color: r.f1_after > r.f1_before ? '#10b981' : 'inherit' }}>
                {r.f1_after != null ? `${(r.f1_after * 100).toFixed(1)}%` : '—'}
              </td>
              <td>{r.duration_s != null ? `${r.duration_s.toFixed(1)}s` : '—'}</td>
              <td>
                <span className={`gnn-retrain-badge ${r.model_swapped ? 'promoted' : 'kept'}`}>
                  {r.model_swapped ? '✓ Promoted' : 'Unchanged'}
                </span>
              </td>
              <td className="gnn-notes">{r.notes || '—'}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

// ─── Main FP Metrics Section ─────────────────────────────────────────────────
function FPMetricsSection({ authToken, isAdmin }) {
  const [metrics, setMetrics] = useState(null)
  const [loading, setLoading]  = useState(true)
  const [tab, setTab]          = useState('overview')
  const [msg, setMsg]          = useState(null)
  const refreshRef = useRef(null)

  const flash = (type, text) => { setMsg({ type, text }); setTimeout(() => setMsg(null), 5000) }

  const load = useCallback(async () => {
    // Don't show spinner on background refreshes (only on initial load)
    try {
      const data = await getFPMetrics(authToken)
      setMetrics(data)
    } catch (e) { flash('err', e.message) }
    finally { setLoading(false) }
  }, [authToken])

  useEffect(() => {
    setLoading(true)
    load()
    // Auto-refresh every 30s so live GNN progress and label counts update
    refreshRef.current = setInterval(load, 30000)
    return () => clearInterval(refreshRef.current)
  }, [load])

  const handlePromote = async (fp) => {
    try { await promoteFPToWhitelist(authToken, fp); flash('ok', 'Pattern promoted to global whitelist'); load() }
    catch (e) { flash('err', e.message) }
  }
  const handleUnsuppress = async (fp) => {
    try { await unsuppressFPPattern(authToken, fp); flash('ok', 'Suppression removed'); load() }
    catch (e) { flash('err', e.message) }
  }

  const s = metrics?.summary || {}
  const nextRetrain = s.next_retrain_at ?? '—'

  return (
    <div className="fpm-root">
      {/* Header */}
      <div className="fpm-header">
        <div>
          <h3 className="fpm-title">🧠 Self-Learning FP Metrics</h3>
          <p className="fpm-subtitle">
            Pattern fingerprinting + GCN confidence decay pipeline. Auto-suppresses recurring false positives.
          </p>
        </div>
        <button className="air-refresh-btn" onClick={load} disabled={loading} title="Refresh">
          {loading ? <span className="air-spin" /> : '↻'}
        </button>
      </div>

      {msg && <div className={`air-flash air-flash-${msg.type}`}>{msg.text}</div>}

      {/* GNN Status */}
      <GNNStatusCard gnn={metrics?.gnn} loading={loading} />

      {/* Summary pills */}
      <div className="fpm-pills-row">
        <div className="fpm-pill fpm-pill-blue">
          <span className="fpm-pill-num">{loading ? '…' : s.total_feedback ?? 0}</span>
          <span className="fpm-pill-lbl">Total Dismissals</span>
        </div>
        <div className="fpm-pill fpm-pill-purple">
          <span className="fpm-pill-num">{loading ? '…' : s.total_patterns ?? 0}</span>
          <span className="fpm-pill-lbl">Unique Patterns</span>
        </div>
        <div className="fpm-pill fpm-pill-red">
          <span className="fpm-pill-num">{loading ? '…' : s.auto_suppressed ?? 0}</span>
          <span className="fpm-pill-lbl">Auto-Suppressed</span>
        </div>
        <div className="fpm-pill fpm-pill-amber">
          <span className="fpm-pill-num">{loading ? '…' : s.whitelist_candidates ?? 0}</span>
          <span className="fpm-pill-lbl">Whitelist Candidates</span>
        </div>
        <div className="fpm-pill fpm-pill-green">
          <span className="fpm-pill-num">{loading ? '…' : s.whitelisted ?? 0}</span>
          <span className="fpm-pill-lbl">Globally Whitelisted</span>
        </div>
        <div className="fpm-pill fpm-pill-gray">
          <span className="fpm-pill-num">{loading ? '…' : nextRetrain}</span>
          <span className="fpm-pill-lbl">Labels to Next Retrain</span>
        </div>
      </div>

      {/* Sub-tabs */}
      <div className="fpm-tabs">
        {[
          { id: 'overview',    label: '📊 Overview' },
          { id: 'gnn',         label: '🧬 GNN Training' },
          { id: 'suppressed',  label: `🚫 Suppressed (${s.auto_suppressed ?? 0})` },
          { id: 'candidates',  label: `⭐ Candidates (${s.whitelist_candidates ?? 0})` },
        ].map(t => (
          <button key={t.id} className={`fpm-tab ${tab === t.id ? 'active' : ''}`}
            onClick={() => setTab(t.id)}>
            {t.label}
          </button>
        ))}
      </div>

      {/* Tab content */}
      {tab === 'overview' && (
        <div className="fpm-charts-grid">
          <div className="fpm-chart-card">
            <div className="fpm-chart-title">Top FP Rules</div>
            <FPBarChart data={metrics?.by_rule} colorKey="rule" />
          </div>
          <div className="fpm-chart-card">
            <div className="fpm-chart-title">By File Extension</div>
            <FPBarChart data={metrics?.by_extension} colorKey="ext" />
          </div>
          <div className="fpm-chart-card fpm-chart-full">
            <div className="fpm-chart-title">30-Day Dismissal Trend</div>
            <FPTrendLine daily={metrics?.daily_trend} />
          </div>
          {metrics?.last_retrain && (
            <div className="fpm-chart-card fpm-chart-full">
              <div className="fpm-chart-title">Last GNN Retraining Run</div>
              <div className="fpm-retrain-row">
                <span>🕐 {metrics.last_retrain.triggered_at?.slice(0,10)}</span>
                <span>📦 {metrics.last_retrain.training_size?.toLocaleString() ?? '—'} labels</span>
                {metrics.last_retrain.f1_before != null && (
                  <span>F1: {(metrics.last_retrain.f1_before * 100).toFixed(1)}% → {(metrics.last_retrain.f1_after * 100).toFixed(1)}%</span>
                )}
                {metrics.last_retrain.duration_s != null && (
                  <span>⏱ {metrics.last_retrain.duration_s.toFixed(1)}s</span>
                )}
                <span className={`fpm-retrain-badge ${metrics.last_retrain.model_swapped ? 'promoted' : 'kept'}`}>
                  {metrics.last_retrain.model_swapped ? '✓ Model promoted' : 'Model unchanged'}
                </span>
              </div>
            </div>
          )}
        </div>
      )}

      {tab === 'gnn' && (
        <div className="fpm-gnn-tab">
          {/* Live training progress */}
          <GNNLiveProgress authToken={authToken} />

          {/* Daemon status + signal breakdown */}
          <div className="gnn-daemon-banner" style={{marginTop:16}}>
            <div className="gnn-daemon-status">
              <span className="gnn-daemon-pulse" />
              <span className="gnn-daemon-label">
                {metrics?.gnn?.retrain_in_progress
                  ? '⟳ GNN Training In Progress…'
                  : '🟢 Continuous Trainer Active — auto-retrains every 6h'}
              </span>
            </div>
          <div className="gnn-daemon-meta">
              {/* Show total from signal_breakdown OR fall back to sidecar web+local samples */}
              {(() => {
                const sd = metrics?.signal_breakdown || {}
                const dbLabels = sd.total_labels || 0
                const webLabels = sd.gnn_web_samples || 0
                const localLabels = sd.gnn_local_samples || 0
                const total = dbLabels > 0 ? dbLabels : (webLabels + localLabels)
                const label = dbLabels > 0
                  ? `${total.toLocaleString()} DB labels`
                  : total > 0
                    ? `${total.toLocaleString()} training samples (${webLabels.toLocaleString()} NVD + ${localLabels.toLocaleString()} local)`
                    : '0 labels'
                return <span>📦 {label} available</span>
              })()}
              <span>🔁 {metrics?.gnn?.retrain_count ?? 0} training runs</span>
              {metrics?.gnn?.checkpoint_exists && <span style={{color:'#10b981'}}>✓ Model on disk</span>}
              {metrics?.gnn?.checkpoint_age_h != null && (
                <span style={{color: metrics.gnn.checkpoint_age_h < 24 ? '#94a3b8' : '#f59e0b'}}>
                  · checkpoint {metrics.gnn.checkpoint_age_h < 1
                    ? `${Math.round(metrics.gnn.checkpoint_age_h * 60)}m old`
                    : `${metrics.gnn.checkpoint_age_h.toFixed(1)}h old`}
                </span>
              )}
            </div>
          </div>

          <GNNSignalBreakdown breakdown={metrics?.signal_breakdown} loading={loading} />

          <div className="fpm-chart-card fpm-chart-full" style={{ marginTop: 16 }}>
            <div className="fpm-chart-title">Retraining History</div>
            {(!metrics?.retrain_history || metrics.retrain_history.length === 0) ? (
              <div style={{padding:'24px',textAlign:'center',color:'var(--text-muted)',fontSize:'0.85rem'}}>
                <div style={{fontSize:'2rem',marginBottom:8}}>⏳</div>
                <strong>No completed runs yet.</strong>
                <p style={{marginTop:6}}>Click ▶ Train Now above to start training immediately.<br/>
                {(metrics?.signal_breakdown?.total_labels || 0).toLocaleString()} labels are ready.</p>
              </div>
            ) : (
              <RetrainHistoryTable runs={metrics?.retrain_history} />
            )}
          </div>
        </div>
      )}

      {tab === 'suppressed' && (
        <FPPatternTable
          patterns={metrics?.suppressed_patterns}
          onPromote={handlePromote}
          onUnsuppress={handleUnsuppress}
          isAdmin={isAdmin}
          type="suppressed"
        />
      )}

      {tab === 'candidates' && (
        <FPPatternTable
          patterns={metrics?.whitelist_candidates}
          onPromote={handlePromote}
          onUnsuppress={handleUnsuppress}
          isAdmin={isAdmin}
          type="candidates"
        />
      )}
    </div>
  )
}
